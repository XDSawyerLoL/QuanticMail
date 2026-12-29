//go:build windows && cgo && pqopenssl

package main

import (
 "bytes"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
 "io"
)

func TestWindowsDocumentCustody(t *testing.T){
 key:=bytes.Repeat([]byte{7},32)
 address:="alice~"+strings.Repeat("a",32)+"@quantic"
 device:="d-"+strings.Repeat("b",32)
 id:=strings.Repeat("c",32)
 p:=documentPayload{"private-test.txt",bytes.Repeat([]byte("synthetic document "),3000)}
 record,e:=sealDocument(key,address,device,id,p);if e!=nil{t.Fatal(e)}
 if bytes.Contains(record,[]byte(p.Name))||bytes.Contains(record,p.Data){t.Fatal("plaintext in record")}
 got,e:=openDocument(key,address,device,id,record)
 if e!=nil||got.Name!=p.Name||!bytes.Equal(got.Data,p.Data){t.Fatal("roundtrip",e)}
 if _,e=openDocument(key,address,device,strings.Repeat("d",32),record);e==nil{t.Fatal("document substitution accepted")}
 if _,e=openDocument(key,address+"x",device,id,record);e==nil{t.Fatal("identity substitution accepted")}
 if _,e=openDocument(bytes.Repeat([]byte{8},32),address,device,id,record);e==nil{t.Fatal("wrong key accepted")}
 bad:=append([]byte(nil),record...);bad[len(bad)-1]^=1
 if _,e=openDocument(key,address,device,id,bad);e==nil{t.Fatal("tampered document accepted")}
 for _,name:=range []string{"..","../escape","CON.txt","test.txt:stream","trailing."}{
  if _,e=sealDocument(key,address,device,id,documentPayload{name,[]byte("x")});e==nil{t.Fatal("unsafe name accepted",name)}
 }
 if _,e=sealDocument(key,address,device,id,documentPayload{"big.txt",make([]byte,documentMax+1)});e==nil{t.Fatal("oversize accepted")}
}
func TestWindowsDocumentPrivateImportExport(t *testing.T){
 parent:=t.TempDir()
 source:=filepath.Join(parent,"synthetic.txt")
 data:=bytes.Repeat([]byte("fixture only"),100)
 if e:=os.WriteFile(source,data,0600);e!=nil{t.Fatal(e)}
 p,e:=readDocumentSource(source);if e!=nil||!bytes.Equal(p.Data,data){t.Fatal("source",e)}
 link:=filepath.Join(parent,"hardlink.txt")
 if e=os.Link(source,link);e!=nil{t.Fatal(e)}
 if _,e=readDocumentSource(source);e==nil{t.Fatal("hardlink accepted")}
 if e=os.Remove(link);e!=nil{t.Fatal(e)}
 dir,e:=exportDocument(parent,strings.Repeat("1",32),p);if e!=nil{t.Fatal(e)}
 got,e:=readDocumentBytes(filepath.Join(dir,p.Name),documentMax)
 if e!=nil||!bytes.Equal(got,data){t.Fatal("private export",e)}
 if _,e=exportDocument(parent,strings.Repeat("1",32),p);e==nil{t.Fatal("export overwrote existing folder")}
 original,e:=os.ReadFile(source);if e!=nil||!bytes.Equal(original,data){t.Fatal("original changed",e)}
}


func TestWindowsDocumentEnrollmentRoundTrip(t *testing.T){
 parent:=t.TempDir()
 pw:=[]byte("synthetic device classical password")
 pq:=[]byte("synthetic device postquantum password")
 owner:=[]byte("synthetic independent owner password")
 _,dir,e:=prepareWindowsEnrollmentVault(parent,"testdocs",strings.Repeat("c",64),pw,pq,owner)
 if e!=nil{t.Fatal(e)}
 r,e:=readPendingEnrollment(dir);if e!=nil{t.Fatal(e)}
 draft,e:=readLocalCustody(dir,"draft",r,pw,pq);if e!=nil{t.Fatal(e)};defer clear(draft)
 key,e:=documentKey(draft,r);if e!=nil{t.Fatal(e)};defer clear(key)
 if bytes.Equal(key,draft){t.Fatal("domain separation failed")}
 data:=bytes.Repeat([]byte("synthetic file 0123456789"),350000)
 data=data[:documentMax]
 source:=filepath.Join(parent,"large-test.pdf")
 if e=os.WriteFile(source,data,0600);e!=nil{t.Fatal(e)}
 p,e:=readDocumentSource(source);if e!=nil{t.Fatal(e)};defer clear(p.Data)
 entry,e:=addDocument(dir,key,r,p);if e!=nil{t.Fatal(e)}
 clear(key);clear(draft)
 // Close and re-open the existing encrypted enrollment custody.
 r,e=readPendingEnrollment(dir);if e!=nil{t.Fatal(e)}
 next,e:=readLocalCustody(dir,"draft",r,pw,pq);if e!=nil{t.Fatal(e)};defer clear(next)
 reopened,e:=documentKey(next,r);if e!=nil{t.Fatal(e)};defer clear(reopened)
 ids,e:=documentIDs(dir);if e!=nil||len(ids)!=1||ids[0]!=entry.ID{t.Fatal("inventory",e)}
 actual,e:=readDocument(dir,entry.ID,reopened,r);if e!=nil{t.Fatal(e)};defer clear(actual.Data)
 if actual.Name!=p.Name||!bytes.Equal(actual.Data,data){t.Fatal("reopened document differs")}
 if _,e=readDocument(dir,entry.ID,next,r);e==nil{t.Fatal("raw draft key accepted")}
 out,e:=exportDocument(parent,entry.ID,actual);if e!=nil{t.Fatal(e)}
 exported,e:=readDocumentBytes(filepath.Join(out,p.Name),documentMax);if e!=nil||!bytes.Equal(exported,data){t.Fatal("export changed",e)}
 original,e:=os.ReadFile(source);if e!=nil||!bytes.Equal(original,data){t.Fatal("original changed",e)}
 if _,e=winReadPrivate(documentFile(dir,entry.ID),documentRecordMax);e==nil{t.Fatal("general storage limit weakened")}
}


func TestWindowsDocumentSession(t *testing.T){
 dir:=filepath.Join(t.TempDir(),"private")
 if e:=winCreatePrivateDirectory(dir);e!=nil{t.Fatal(e)}
 key:=bytes.Repeat([]byte{7},32)
 var r enrollmentRequest
 input:="{\"operation\":\"list\",\"request\":{}}\n{\"operation\":\"list\",\"request\":{}}\n{\"operation\":\"lock\",\"request\":{}}\n"
 var out bytes.Buffer
 if e:=serveDocumentSession(dir,r,key,strings.NewReader(input),&out,time.Second,func(string)bool{return false});e!=nil{t.Fatal(e)}
 if strings.Count(out.String(),"\"status\":\"listed\"")!=2||strings.Count(out.String(),"document-session-ready")!=1{t.Fatal("unexpected session responses",out.String())}
 out.Reset()
 if e:=serveDocumentSession(dir,r,key,strings.NewReader("{\"operation\":\"send\",\"request\":{}}\n"),&out,time.Second,func(string)bool{return false});e==nil{t.Fatal("out of scope operation accepted")}
 pipe,w:=io.Pipe();defer pipe.Close();defer w.Close()
 out.Reset()
 finished:=make(chan error,1)
 go func(){finished<-serveDocumentSession(dir,r,key,pipe,&out,20*time.Millisecond,func(string)bool{return false})}()
 select{case e:=<-finished:if e!=nil{t.Fatal(e)};case <-time.After(time.Second):t.Fatal("expired session kept waiting")}
 if strings.Contains(out.String(),"\"status\":\"listed\""){t.Fatal("unexpected operation")}
}


func TestWindowsDocumentDelete(t *testing.T){
 parent:=t.TempDir()
 pw:=[]byte("synthetic device classical password")
 pq:=[]byte("synthetic device postquantum password")
 owner:=[]byte("synthetic independent owner password")
 _,dir,e:=prepareWindowsEnrollmentVault(parent,"deldocs",strings.Repeat("d",64),pw,pq,owner)
 if e!=nil{t.Fatal(e)}
 r,e:=readPendingEnrollment(dir);if e!=nil{t.Fatal(e)}
 draft,e:=readLocalCustody(dir,"draft",r,pw,pq);if e!=nil{t.Fatal(e)};defer clear(draft)
 key,e:=documentKey(draft,r);if e!=nil{t.Fatal(e)};defer clear(key)
 keep,e:=addDocument(dir,key,r,documentPayload{"keep.txt",[]byte("kept synthetic content")});if e!=nil{t.Fatal(e)}
 gone,e:=addDocument(dir,key,r,documentPayload{"gone.txt",[]byte("removed synthetic content")});if e!=nil{t.Fatal(e)}
 exported,e:=exportDocument(parent,gone.ID,documentPayload{"gone.txt",[]byte("removed synthetic content")});if e!=nil{t.Fatal(e)}
 run:=func(op,id string,approve bool)(string,error){
  var out bytes.Buffer
  e:=executeDocument(op,dir,key,r,documentRequest{ID:id},&out,func(string)bool{return approve})
  return out.String(),e
 }
 // Refusals leave every record in place.
 if _,e=run("--gui-document-delete-lab",gone.ID,false);e==nil{t.Fatal("delete without confirmation accepted")}
 if _,e=os.Lstat(documentFile(dir,gone.ID));e!=nil{t.Fatal("record removed without confirmation")}
 if e=deleteDocument(dir,gone.ID,bytes.Repeat([]byte{9},32),r);e==nil{t.Fatal("wrong key deleted a record")}
 if _,e=os.Lstat(documentFile(dir,gone.ID));e!=nil{t.Fatal("record removed with wrong key")}
 if _,e=run("--gui-document-delete-lab",strings.Repeat("e",32),true);e==nil{t.Fatal("missing record accepted")}
 bad:=documentRequest{ID:"../"+gone.ID}
 if validateDocumentRequest("--gui-document-delete-lab",&bad)==nil{t.Fatal("traversal accepted")}
 withPath:=documentRequest{ID:gone.ID,Path:parent}
 if validateDocumentRequest("--gui-document-delete-lab",&withPath)==nil{t.Fatal("path accepted for delete")}
 // A record copied under another id does not authenticate and is kept.
 forged:=strings.Repeat("f",32)
 raw,e:=readDocumentBytes(documentFile(dir,gone.ID),documentRecordMax);if e!=nil{t.Fatal(e)}
 if e=writeDocumentBytes(documentFile(dir,forged),raw,documentRecordMax);e!=nil{t.Fatal(e)}
 if _,e=run("--gui-document-delete-lab",forged,true);e==nil{t.Fatal("substituted record deleted")}
 if _,e=os.Lstat(documentFile(dir,forged));e!=nil{t.Fatal("substituted record removed")}
 if e=os.Remove(documentFile(dir,forged));e!=nil{t.Fatal(e)}
 // Confirmed delete removes exactly one record.
 out,e:=run("--gui-document-delete-lab",gone.ID,true)
 if e!=nil||!strings.Contains(out,"\"status\":\"deleted\""){t.Fatal("delete failed",e,out)}
 if _,e=os.Lstat(documentFile(dir,gone.ID));!os.IsNotExist(e){t.Fatal("record still present")}
 ids,e:=documentIDs(dir);if e!=nil||len(ids)!=1||ids[0]!=keep.ID{t.Fatal("inventory after delete",ids,e)}
 kept,e:=readDocument(dir,keep.ID,key,r);if e!=nil||string(kept.Data)!="kept synthetic content"{t.Fatal("other document changed",e)}
 exportedCopy,e:=readDocumentBytes(filepath.Join(exported,"gone.txt"),documentMax)
 if e!=nil||string(exportedCopy)!="removed synthetic content"{t.Fatal("exported copy touched",e)}
 if _,e=run("--gui-document-delete-lab",gone.ID,true);e==nil{t.Fatal("second delete accepted")}
 // Session: delete is in scope, refusals are reported, nothing else runs.
 var sess bytes.Buffer
 input:="{\"operation\":\"delete\",\"request\":{\"id\":\""+keep.ID+"\"}}\n{\"operation\":\"lock\",\"request\":{}}\n"
 if e=serveDocumentSession(dir,r,key,strings.NewReader(input),&sess,time.Minute,func(op string)bool{return op=="--gui-document-delete-lab"});e!=nil{t.Fatal(e)}
 if !strings.Contains(sess.String(),"\"status\":\"deleted\""){t.Fatal("session delete failed",sess.String())}
 if ids,e=documentIDs(dir);e!=nil||len(ids)!=0{t.Fatal("session inventory",ids,e)}
}
