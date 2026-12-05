package webclient

import (
 "bytes"
 "image"
 "image/png"
 "io/fs"
 "net/http"
 "strconv"
 "sync"

 "golang.org/x/image/draw"
 "golang.org/x/image/webp"
)

// Serve install icons resized from the approved, embedded artwork.
func modernIconHandler(next http.Handler, root fs.FS) http.Handler {
 sizes := map[string]int{
  "/assets/img/owpengram-modern-16.png":16,
  "/assets/img/owpengram-modern-32.png":32,
  "/assets/img/owpengram-modern-180.png":180,
  "/assets/img/owpengram-modern-192.png":192,
  "/assets/img/owpengram-modern-512.png":512,
 }
 var once sync.Once
 icons := make(map[int][]byte)
 return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  size,ok:=sizes[r.URL.Path]
  if !ok {next.ServeHTTP(w,r);return}
  if r.Method!=http.MethodGet && r.Method!=http.MethodHead {
   w.Header().Set("Allow","GET, HEAD")
   http.Error(w,"method not allowed",405)
   return
  }
  once.Do(func(){
   data,err:=fs.ReadFile(root,"assets/img/owpengram-modern.webp")
   if err!=nil{return}
   src,err:=webp.Decode(bytes.NewReader(data))
   if err!=nil{return}
   for _,n:=range sizes {
    dst:=image.NewRGBA(image.Rect(0,0,n,n))
    draw.CatmullRom.Scale(dst,dst.Bounds(),src,src.Bounds(),draw.Src,nil)
    var buf bytes.Buffer
    if png.Encode(&buf,dst)==nil {icons[n]=buf.Bytes()}
   }
  })
  b:=icons[size]
  if b==nil {http.NotFound(w,r);return}
  w.Header().Set("Content-Type","image/png")
  w.Header().Set("X-Content-Type-Options","nosniff")
  w.Header().Set("Cache-Control","public, max-age=86400")
  w.Header().Set("Content-Length",strconv.Itoa(len(b)))
  if r.Method==http.MethodGet{_,_=w.Write(b)}
 })
}
