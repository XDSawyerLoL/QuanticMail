package main

import (
 "strings"
 "testing"
)

func TestPseudonymAcceptsPersonalNames(t *testing.T){
 for _,s:=range []string{"valentin","val.hern","quantic_fan","v42","abc",strings.Repeat("a",32)}{
  if !validPseudonym(s){t.Fatalf("refused %q",s)}
  addr,ok:=pseudonymAddress(s,strings.Repeat("0123456789abcdef",2))
  if !ok||!strings.HasPrefix(addr,s+"~")||!strongAddr.MatchString(addr){t.Fatalf("bad address for %q: %q",s,addr)}
 }
}

func TestPseudonymRefusesUnsafeOrMisleadingNames(t *testing.T){
 for _,s:=range []string{
  "","ab",strings.Repeat("a",33),"Valentin","val entin","..x","-val","val-","val.","val_",
  "va..l","va.-l","été","val\\x","val/x","val\"x","val~x","val@quantic","C:\\Temp",
  "alpha","admin","quantic","support","test","root","operateur",
 }{
  if validPseudonym(s){t.Fatalf("accepted %q",s)}
  if _,ok:=pseudonymAddress(s,strings.Repeat("a",32));ok{t.Fatalf("address built for %q",s)}
 }
}

func TestPseudonymAddressNeedsFullRandomToken(t *testing.T){
 for _,tok:=range []string{"",strings.Repeat("a",31),strings.Repeat("a",33),strings.Repeat("g",32),strings.Repeat("A",32)}{
  if _,ok:=pseudonymAddress("valentin",tok);ok{t.Fatalf("weak token accepted %q",tok)}
 }
}

func TestVaultAddressStaysBoundToItsDirectory(t *testing.T){
 tok:="0123456789abcdef"+"fedcba9876543210"
 dir:="quantic-test-0123456789abcdef"
 for _,a:=range []string{"alpha~"+tok+"@quantic","valentin~"+tok+"@quantic"}{
  if !vaultAddressMatchesDir(a,dir){t.Fatalf("refused %q",a)}
 }
 for _,c:=range [][2]string{
  {"valentin~"+tok+"@quantic","quantic-test-fedcba9876543210"},
  {"admin~"+tok+"@quantic",dir},
  {"valentin~"+tok+"@quantic","quantic-enroll-0123456789abcdef"},
  {"valentin~"+tok+"@quantic",dir+"0"},
  {"valentin~"+tok,dir},
 }{
  if vaultAddressMatchesDir(c[0],c[1]){t.Fatalf("accepted %v",c)}
 }
}
