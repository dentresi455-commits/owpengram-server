package webclient

import (
 "net/http"
 "net/http/httptest"
 "strings"
 "testing"
 "time"
)

func TestVerifiedHandoffRequiresSessionOriginAndExactChallenge(t *testing.T){
 token:=strings.Repeat("a",43)
 b:=&TelegramBridge{origin:"https://example.com",sessions:map[string]*telegramSession{
  token:{phone:"998901234567",code:"123456",loginChallenge:"local-challenge",expires:time.Now().Add(time.Minute),codeExpires:time.Now().Add(time.Minute)},
 }}
 call:=func(origin,challenge string,withCookie bool)*httptest.ResponseRecorder{
  req:=httptest.NewRequest(http.MethodPost,"https://example.com/auth/code",strings.NewReader(`{"phone":"+998901234567","challenge":"`+challenge+`"}`))
  req.Header.Set("Origin",origin)
  req.Header.Set("X-OwpenGram-Login","1")
  if withCookie{req.AddCookie(&http.Cookie{Name:telegramCookie,Value:token})}
  w:=httptest.NewRecorder()
  b.verifiedHandoff(w,req)
  return w
 }
 for _,tc:=range []struct{origin,challenge string;cookie bool;status int}{
  {"https://other.example","local-challenge",true,403},
  {"https://example.com","local-challenge",false,401},
  {"https://example.com","wrong-challenge",true,409},
  {"https://example.com","local-challenge",true,200},
  {"https://example.com","local-challenge",true,409},
 }{
  w:=call(tc.origin,tc.challenge,tc.cookie)
  if w.Code!=tc.status{t.Fatalf("status %d, want %d",w.Code,tc.status)}
  if tc.status==200&&!strings.Contains(w.Body.String(),"123456"){t.Fatal("missing local code")}
  if tc.status!=200&&strings.Contains(w.Body.String(),"123456"){t.Fatal("code leaked")}
 }
}
