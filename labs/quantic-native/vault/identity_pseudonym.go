package main

// Pseudonym chosen by the person on first run (criterion 2 of docs/HUB-V1.md).
// It is a public label only: the address keeps 128 random bits after "~", so
// two people choosing the same pseudonym never share an address. Validation is
// pure and runs before any native dialog, directory lock or key generation.
import "regexp"

var pseudonymRE=regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{2,31}$`)

// Names that could be mistaken for the service, an operator or the former
// synthetic identities. Compared exactly, after the character check.
var reservedPseudonyms=map[string]bool{
 "alpha":true,"admin":true,"administrateur":true,"quantic":true,"quanticsillage":true,
 "quantic-sillage":true,"support":true,"securite":true,"security":true,"root":true,
 "system":true,"systeme":true,"operateur":true,"operator":true,"test":true,
}

func validPseudonym(s string)bool{
 if !pseudonymRE.MatchString(s)||reservedPseudonyms[s]{return false}
 last:=s[len(s)-1]
 if last=='.'||last=='-'||last=='_'{return false}
 for i:=1;i<len(s);i++{
  a,b:=s[i-1],s[i]
  if (a=='.'||a=='-'||a=='_')&&(b=='.'||b=='-'||b=='_'){return false}
 }
 return true
}

// pseudonymAddress builds the local Quantic ID address from a validated
// pseudonym and the 32 hex characters of the random token.
func pseudonymAddress(pseudonym,token string)(string,bool){
 if !validPseudonym(pseudonym)||len(token)!=32{return "",false}
 addr:=pseudonym+"~"+token+"@quantic"
 if !strongAddr.MatchString(addr){return "",false}
 return addr,true
}

// vaultAddressMatchesDir binds a listed vault to its directory: the address
// label is either the former "alpha" or a valid pseudonym, and the first 16
// hex characters of its random token are the directory suffix.
func vaultAddressMatchesDir(addr,dirName string)bool{
 const prefix="quantic-test-"
 if !strongAddr.MatchString(addr)||len(dirName)!=len(prefix)+16||dirName[:len(prefix)]!=prefix{return false}
 i:=0
 for i<len(addr)&&addr[i]!='~'{i++}
 if i==len(addr){return false}
 label,token:=addr[:i],addr[i+1:]
 if label!="alpha"&&!validPseudonym(label){return false}
 return len(token)>=16&&token[:16]==dirName[len(prefix):]
}
