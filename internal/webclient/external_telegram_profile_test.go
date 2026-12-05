package webclient

import (
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestTelegramProfileHandoff(t *testing.T){
 token:=strings.Repeat("b",43)
 b:=&TelegramBridge{origin:"https://example.com",sessions:map[string]*telegramSession{
  token:{phone:"998901234567",profile:tgVerifiedProfile{FirstName:"Test",LastName:"User",Username:"testuser",PictureURL:"https://cdn4.telesco.pe/file/test.jpg",Subject:"external-id"},expires:time.Now().Add(time.Minute)},
 }}
 req:=httptest.NewRequest(http.MethodPost,"https://example.com/auth/verified",strings.NewReader("{}"))
 req.Header.Set("Origin",b.origin);req.Header.Set("X-OwpenGram-Login","1")
 req.AddCookie(&http.Cookie{Name:telegramCookie,Value:token})
 w:=httptest.NewRecorder();b.verifiedHandoff(w,req)
 var got map[string]any
 if w.Code!=200||json.Unmarshal(w.Body.Bytes(),&got)!=nil{t.Fatalf("invalid profile handoff: %d",w.Code)}
 if got["first_name"]!="Test"||got["last_name"]!="User"||got["username"]!="testuser"||got["has_picture"]!=true{t.Fatal("missing verified profile")}
 if _,ok:=got["picture"];ok{t.Fatal("raw photo URL leaked")}
 if strings.Contains(w.Body.String(),"external-id"){t.Fatal("external identity leaked unnecessarily")}
}

func TestTelegramPhotoURLAllowlist(t *testing.T){
 for _,url:=range []string{"http://cdn4.telesco.pe/file/test","https://cdn4.telesco.pe.evil.test/file/test","https://127.0.0.1/file/test","https://cdn4.telesco.pe:8080/file/test","https://user@cdn4.telesco.pe/file/test","https://cdn4.telesco.pe/elsewhere"}{
  if allowedTelegramPhoto(url)!=""{t.Fatalf("unsafe URL accepted: %s",url)}
 }
 if allowedTelegramPhoto("https://cdn4.telesco.pe/file/test")==""{t.Fatal("official CDN rejected")}
 if cleanTelegramUsername("@testuser")!="testuser"||cleanTelegramUsername("invalid name")!=""{t.Fatal("username validation failed")}
}
