package webclient

import (
 "image/png"
 "net/http"
 "net/http/httptest"
 "testing"
)

func TestModernInstallIcons(t *testing.T) {
 if !Available(){t.Skip("web client not embedded")}
 h:=Handler()
 for path,size:=range map[string]int{
  "/assets/img/owpengram-modern-16.png":16,
  "/assets/img/owpengram-modern-32.png":32,
  "/assets/img/owpengram-modern-180.png":180,
  "/assets/img/owpengram-modern-192.png":192,
  "/assets/img/owpengram-modern-512.png":512,
 }{
  w:=httptest.NewRecorder()
  h.ServeHTTP(w,httptest.NewRequest(http.MethodGet,path,nil))
  if w.Code!=200 || w.Header().Get("Content-Type")!="image/png" {t.Fatalf("%s: status %d, content-type %s",path,w.Code,w.Header().Get("Content-Type"))}
  cfg,err:=png.DecodeConfig(w.Body)
  if err!=nil||cfg.Width!=size||cfg.Height!=size {t.Fatalf("%s: size %dx%d, error %v",path,cfg.Width,cfg.Height,err)}
 }
}
