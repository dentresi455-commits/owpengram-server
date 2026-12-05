package webclient

import (
 "bytes"
 "image"
 "image/jpeg"
 _ "image/png"
 "io"
 "net/http"
 "net/url"
 "regexp"
 "strings"
 "unicode"
 "time"

 "golang.org/x/image/draw"
 _ "golang.org/x/image/webp"
)

// Profile claims are accepted only after the existing JWT signature,
// issuer, audience, nonce, expiry and verified phone checks have passed.
// The Telegram subject is separate from OwpenGram's own user ID.
type tgVerifiedProfile struct {
 Phone, FirstName, LastName, Username, PictureURL, Subject string
}

var tgUsernamePattern=regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{4,31}$")
var tgPhotoHostPattern=regexp.MustCompile("^cdn[0-9]+[.]telesco[.]pe$")

func cleanTelegramName(s string,max int) string {
 s=strings.Map(func(r rune)rune{if unicode.IsControl(r){return ' '};return r},s)
 s=strings.Join(strings.Fields(s)," ")
 runes:=[]rune(s)
 if len(runes)>max{runes=runes[:max]}
 return strings.TrimSpace(string(runes))
}

func cleanTelegramUsername(s string) string {
 s=strings.TrimPrefix(strings.TrimSpace(s),"@")
 if !tgUsernamePattern.MatchString(s){return ""}
 return s
}

// Only the Telegram CDN documented for the signed picture claim may be
// contacted. No arbitrary remote URLs, credentials, ports or redirects.
func allowedTelegramPhoto(raw string) string {
 if raw==""||len(raw)>4096{return ""}
 u,err:=url.Parse(raw)
 if err!=nil||u.Scheme!="https"||u.User!=nil||u.Fragment!=""||u.Port()!=""||!strings.HasPrefix(u.Path,"/file/"){return ""}
 if !tgPhotoHostPattern.MatchString(strings.ToLower(u.Hostname())){return ""}
 return u.String()
}

// This endpoint serves only the photo of the verified same-origin browser
// after its own local login proof was handed off. It never accepts a URL
// from a client. The image is decoded, size-limited and re-encoded as JPEG.
func (b *TelegramBridge) verifiedProfilePhoto(w http.ResponseWriter,r *http.Request){
 w.Header().Set("Cache-Control","no-store, private")
 w.Header().Set("X-Content-Type-Options","nosniff")
 w.Header().Set("Referrer-Policy","no-referrer")
 if r.Method!=http.MethodPost||r.Header.Get("Origin")!=b.origin||r.Header.Get("X-OwpenGram-Login")!="1"{w.WriteHeader(403);return}
 b.mu.Lock()
 b.cleanup(time.Now())
 s:=b.sessions[tgToken(r)]
 if s==nil||s.phone==""||!s.handoffUsed||s.photoFetched{b.mu.Unlock();w.WriteHeader(401);return}
 source:=allowedTelegramPhoto(s.profile.PictureURL)
 if source==""{b.mu.Unlock();w.WriteHeader(404);return}
 s.photoFetched=true
 b.mu.Unlock()
 req,err:=http.NewRequestWithContext(r.Context(),http.MethodGet,source,nil)
 if err!=nil{w.WriteHeader(502);return}
 client:=&http.Client{Timeout:8*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 resp,err:=client.Do(req)
 if err!=nil{w.WriteHeader(502);return}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{w.WriteHeader(502);return}
 const maxBytes=5<<20
 if resp.ContentLength>maxBytes{w.WriteHeader(413);return}
 data,err:=io.ReadAll(io.LimitReader(resp.Body,maxBytes+1))
 if err!=nil||len(data)>maxBytes{w.WriteHeader(413);return}
 config,format,err:=image.DecodeConfig(bytes.NewReader(data))
 if err!=nil||config.Width<1||config.Height<1||config.Width>2048||config.Height>2048||(format!="jpeg"&&format!="png"&&format!="webp"){w.WriteHeader(415);return}
 src,_,err:=image.Decode(bytes.NewReader(data))
 if err!=nil{w.WriteHeader(415);return}
 width,height:=config.Width,config.Height
 if width>512||height>512{
  if width>=height{height=max(1,height*512/width);width=512}else{width=max(1,width*512/height);height=512}
 }
 dst:=image.NewRGBA(image.Rect(0,0,width,height))
 draw.CatmullRom.Scale(dst,dst.Bounds(),src,src.Bounds(),draw.Src,nil)
 var output bytes.Buffer
 if err:=jpeg.Encode(&output,dst,&jpeg.Options{Quality:88});err!=nil{w.WriteHeader(502);return}
 w.Header().Set("Content-Type","image/jpeg")
 _,_=w.Write(output.Bytes())
}
