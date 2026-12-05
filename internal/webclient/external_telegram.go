package webclient

// External Telegram verification for the staging web client. This is an
// OIDC relying party, NOT the self-hosted Telegram Login provider.
import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"strconv"
	"html/template"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"telesrv/internal/domain"
	"telesrv/internal/otpdelivery"
)

const (
	telegramIssuer = "https://oauth.telegram.org"
	telegramCookie = "__Host-owpg-telegram"
	messengerPreferenceCookie = "__Host-owpg-open-messenger"
	telegramTTL = 5 * time.Minute
)

type telegramSession struct {
	state, verifier, nonce string
	phone, code, deliveryID, loginChallenge string
	expires, codeExpires time.Time
	handoffUsed bool
	profile tgVerifiedProfile
	photoFetched bool
}

type TelegramBridge struct {
	id, secret, origin string
	httpClient *http.Client
	mu sync.Mutex
	sessions map[string]*telegramSession
}

var telegramBridgeOnce sync.Once
var telegramBridge *TelegramBridge

// ExternalTelegramLogin is enabled only by explicitly configured OIDC credentials,
// HTTPS public origin and the existing random-code delivery mode.
func ExternalTelegramLogin() *TelegramBridge {
	telegramBridgeOnce.Do(func() {
		id := strings.TrimSpace(os.Getenv("TELEGRAM_CLIENT_ID"))
		secret := strings.TrimSpace(os.Getenv("TELEGRAM_CLIENT_SECRET"))
		origin := strings.TrimSuffix(strings.TrimSpace(os.Getenv("TELESRV_PUBLIC_BASE_URL")), "/")
		u, err := url.Parse(origin)
		if id == "" || secret == "" || err != nil || u.Scheme != "https" || u.Host == "" ||
			u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" ||
			os.Getenv("TELESRV_PHONE_CODE_DELIVERY_PROVIDER") != "webhook" {
			return
		}
		telegramBridge = &TelegramBridge{id:id, secret:secret, origin:origin,
			httpClient:&http.Client{Timeout:12*time.Second, CheckRedirect:func(*http.Request, []*http.Request) error {return http.ErrUseLastResponse}},
			sessions:make(map[string]*telegramSession)}
	})
	return telegramBridge
}

func tgRandom() (string,error) {
	var v [32]byte
	if _,err:=rand.Read(v[:]);err!=nil{return "",err}
	return base64.RawURLEncoding.EncodeToString(v[:]),nil
}
func tgEqual(a,b string) bool {
	return a!="" && subtle.ConstantTimeCompare([]byte(a),[]byte(b))==1
}
func tgCookie(w http.ResponseWriter, token string, ttl int) {
	http.SetCookie(w,&http.Cookie{Name:telegramCookie,Value:token,Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode,MaxAge:ttl})
}
func tgToken(r *http.Request) string {
	c,e:=r.Cookie(telegramCookie)
	if e!=nil || len(c.Value)!=43{return ""}
	return c.Value
}
func (b *TelegramBridge) cleanup(now time.Time) {
	for k,s:=range b.sessions {
		if !s.expires.After(now){delete(b.sessions,k)}
	}
}
func (b *TelegramBridge) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		switch r.URL.Path {
		case "/":
			// Navigation preference only: this cookie never authorizes an MTProto session.
			// Do not redirect health probes or subresource requests.
			if r.Method == http.MethodGet && (r.Header.Get("Sec-Fetch-Mode") == "navigate" || (r.Header.Get("Sec-Fetch-Mode") == "" && strings.Contains(r.Header.Get("Accept"),"text/html"))) {
				if r.URL.Query().Get("open") == "messenger" {
					http.SetCookie(w,&http.Cookie{Name:messengerPreferenceCookie,Value:"1",Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode,MaxAge:30*24*60*60})
					w.Header().Set("Cache-Control","no-store, private")
					http.Redirect(w,r,"/",http.StatusSeeOther)
					return
				}
				b.mu.Lock()
				b.cleanup(time.Now())
				session:=b.sessions[tgToken(r)]
				verified:=session!=nil && session.phone!="" && !session.handoffUsed
				b.mu.Unlock()
				if verified && r.URL.Query().Get("owpg_verified")!="1" {
					q:=r.URL.Query();q.Set("owpg_verified","1")
					w.Header().Set("Cache-Control","no-store, private")
					http.Redirect(w,r,"/?"+q.Encode(),http.StatusSeeOther)
					return
				}
				pref,err:=r.Cookie(messengerPreferenceCookie)
				if !verified && (err!=nil || pref.Value!="1") {
					w.Header().Set("Cache-Control","no-store, private")
					http.Redirect(w,r,"/auth/start",http.StatusSeeOther)
					return
				}
			}
			next.ServeHTTP(w,r)
		case "/auth/verified","/auth/code":
			b.verifiedHandoff(w,r)
		case "/auth/profile-photo":
			b.verifiedProfilePhoto(w,r)
		case "/auth/telegram","/auth/start","/auth/callback","/auth/logout":
			b.serve(w,r)
		default: next.ServeHTTP(w,r)
		}
	})
}
var tgPage = template.Must(template.New("telegram-verify").Parse(
	`<!doctype html><html lang="uz"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>OwpenGram</title><meta name="application-name" content="OwpenGram"><meta name="theme-color" content="#ffffff"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="OwpenGram"><meta name="apple-mobile-web-app-status-bar-style" content="default"><link rel="manifest" href="/site_apple.webmanifest"><link rel="apple-touch-icon" sizes="180x180" href="/assets/img/owpengram-modern-180.png"><link rel="icon" type="image/png" sizes="192x192" href="/assets/img/owpengram-modern-192.png"><style>
	body{margin:0;background:#f2f6fa;color:#17212b;font:16px system-ui,sans-serif;display:grid;min-height:100vh;min-height:100dvh;box-sizing:border-box;padding:env(safe-area-inset-top,0px) env(safe-area-inset-right,0px) env(safe-area-inset-bottom,0px) env(safe-area-inset-left,0px);place-items:center}main{box-sizing:border-box;background:white;border-radius:22px;max-width:440px;width:calc(100% - 32px);padding:28px;box-shadow:0 4px 30px #1b2c4412}h1{font-size:24px}p{line-height:1.55}a,button{display:block;box-sizing:border-box;text-align:center;text-decoration:none;background:#2481cc;color:#fff;padding:13px;border:0;border-radius:12px;margin:14px 0;width:100%;font:inherit}a.secondary,button.secondary{background:#eef3f8;color:#2481cc}.code{font:700 32px monospace;letter-spacing:5px;text-align:center;background:#eef3f8;padding:16px;border-radius:12px}small{color:#64748b;line-height:1.5;display:block} </style></head><body><main>
	<h1>OwpenGram</h1>{{if .Error}}<p>{{.Error}}</p>{{end}}
	{{if .Phone}}<p>Telegram orqali raqamingiz tasdiqlandi. OwpenGram messenjerida xavfsiz kirish davom etadi.</p><a href="/?open=messenger">Messenjerga qaytish</a><a class="secondary" href="/auth/start?force=1">Qayta tasdiqlash</a><form method="post" action="/auth/logout"><button class="secondary" type="submit">Tasdiqlash seansini yopish</button></form>
	{{else if .Authorization}}<p>Telegram’ning rasmiy autentifikatsiya sahifasiga o‘ting. Telefon raqamingizni ulashishga rozilik bering.</p><form method="get" action="https://oauth.telegram.org/auth">{{range $key, $values := .Authorization}}{{range $values}}<input type="hidden" name="{{$key}}" value="{{.}}">{{end}}{{end}}<button type="submit">Telegram rasmiy sahifasiga o‘tish</button></form><small>Qaytish manzili: {{.RedirectURI}}</small><a class="secondary" href="/auth/telegram">Orqaga</a>{{else}}<p>Telefon raqamingizni Telegram’ning rasmiy sahifasida tasdiqlang. SMS uchun to‘lov olinmaydi.</p><a href="/auth/start">Telegram orqali tasdiqlash</a><a class="secondary" href="/auth/start?form=1">Muqobil tasdiqlash usuli</a><a class="secondary" href="/?open=messenger">Messenjerni ochish</a><small>OwpenGram mustaqil xizmat. Telegram parolingiz yoki Telegram akkauntingizning kirish kodini bu yerga kiritmang.</small>{{end}}
	</main></body></html>`))
type tgPageData struct { Phone, Code, Error string; Authorization url.Values; RedirectURI string }
func tgRender(w http.ResponseWriter, data tgPageData) {
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	_ = tgPage.Execute(w,data)
}
func (b *TelegramBridge) serve(w http.ResponseWriter,r *http.Request) {
	w.Header().Set("Cache-Control","no-store, private")
	w.Header().Set("Pragma","no-cache")
	w.Header().Set("Referrer-Policy","no-referrer")
	w.Header().Set("X-Content-Type-Options","nosniff")
	w.Header().Set("X-Frame-Options","DENY")
	w.Header().Set("Content-Security-Policy","default-src 'none'; img-src 'self'; manifest-src 'self'; style-src 'unsafe-inline'; form-action 'self' https://oauth.telegram.org; base-uri 'none'; frame-ancestors 'none'")
	if r.URL.Path=="/auth/logout" {
		if r.Method!=http.MethodPost || r.Header.Get("Origin")!=b.origin {http.Error(w,"Forbidden",403);return}
		b.mu.Lock();delete(b.sessions,tgToken(r));b.mu.Unlock()
		tgCookie(w,"",-1);http.Redirect(w,r,"/auth/telegram",http.StatusSeeOther);return
	}
	if r.Method!=http.MethodGet {http.Error(w,"Method not allowed",405);return}
	switch r.URL.Path {
	case "/auth/start": b.start(w,r)
	case "/auth/callback": b.callback(w,r)
	default:
		now:=time.Now()
		b.mu.Lock();b.cleanup(now)
		data:=tgPageData{}
		if s:=b.sessions[tgToken(r)]; s!=nil && s.phone!="" {
			data.Phone=s.phone
			// Login codes are released only through the challenge-bound handoff.
		}
		b.mu.Unlock()
		tgRender(w,data)
	}
}
func (b *TelegramBridge) start(w http.ResponseWriter,r *http.Request) {
	if r.URL.Query().Get("force")!="1" {
		b.mu.Lock();b.cleanup(time.Now());s:=b.sessions[tgToken(r)];resume:=s!=nil&&s.phone!=""&&!s.handoffUsed;b.mu.Unlock()
		if resume {log.Print("telegram_oidc stage=resume_verified");http.Redirect(w,r,"/?owpg_verified=1",http.StatusSeeOther);return}
	}
	if id,err:=strconv.ParseUint(b.id,10,64);err!=nil||id==0 {log.Print("telegram_oidc stage=invalid_client_id");tgRender(w,tgPageData{Error:"TG17: Telegram Client ID faqat raqamlardan iborat bo‘lishi kerak."});return}
	token,e1:=tgRandom();state,e2:=tgRandom();verifier,e3:=tgRandom();nonce,e4:=tgRandom()
	if e1!=nil||e2!=nil||e3!=nil||e4!=nil {http.Error(w,"Try again",503);return}
	b.mu.Lock()
	b.cleanup(time.Now())
	delete(b.sessions,tgToken(r))
	if len(b.sessions)>=512 {b.mu.Unlock();http.Error(w,"Try again later",503);return}
	b.sessions[token]=&telegramSession{state:state,verifier:verifier,nonce:nonce,expires:time.Now().Add(telegramTTL)}
	b.mu.Unlock()
	tgCookie(w,token,int(telegramTTL.Seconds()))
	hash:=sha256.Sum256([]byte(verifier))
	q:=url.Values{"client_id":{b.id},"redirect_uri":{b.origin+"/auth/callback"},"response_type":{"code"},"scope":{"openid profile phone"},"state":{state},"nonce":{nonce},"code_challenge":{base64.RawURLEncoding.EncodeToString(hash[:])},"code_challenge_method":{"S256"}}
	if r.URL.Query().Get("form")=="1" {
		log.Print("telegram_oidc stage=authorization_form_ready")
		tgRender(w,tgPageData{Authorization:q,RedirectURI:q.Get("redirect_uri")})
		return
	}
	log.Print("telegram_oidc stage=authorization_redirect")
	location:=telegramIssuer+"/auth?"+q.Encode()
	http.Redirect(w,r,location,http.StatusSeeOther)
}
func (b *TelegramBridge) callback(w http.ResponseWriter,r *http.Request) {
	token:=tgToken(r)
	b.mu.Lock();b.cleanup(time.Now())
	s:=b.sessions[token]
	if s==nil||s.phone!=""||!tgEqual(s.state,r.URL.Query().Get("state")) {b.mu.Unlock();log.Print("telegram_oidc stage=state_mismatch");tgRender(w,tgPageData{Error:"TG01: Tasdiqlash seansi topilmadi. Safari brauzerida qayta boshlang va shu brauzerga qayting."});return}
	delete(b.sessions,token)
	b.mu.Unlock()
	code:=r.URL.Query().Get("code")
	if code==""||len(code)>4096 {tgCookie(w,"",-1);log.Print("telegram_oidc stage=authorization_denied");tgRender(w,tgPageData{Error:"TG02: Telegram ruxsat bermadi yoki tasdiqlash bekor qilindi."});return}
	profile,err:=b.exchange(r.Context(),code,s.verifier,s.nonce)
	if err!=nil {tgCookie(w,"",-1);log.Print("telegram_oidc stage="+err.Error());tgRender(w,tgPageData{Error:"Telegram tasdiqlanmadi ("+err.Error()+"). Qayta urinib ko‘ring yoki xatolik raqamini administratorga yuboring."});return}
	phone:=profile.Phone
	newToken,err:=tgRandom()
	if err!=nil {http.Error(w,"Try again",503);return}
	b.mu.Lock();b.cleanup(time.Now())
	for k,v:=range b.sessions {if v.phone==phone{delete(b.sessions,k)}}
	if len(b.sessions)>=512 {b.mu.Unlock();http.Error(w,"Try again later",503);return}
	b.sessions[newToken]=&telegramSession{phone:phone,profile:profile,expires:time.Now().Add(10*time.Minute)}
	b.mu.Unlock()
	tgCookie(w,newToken,600)
	http.SetCookie(w,&http.Cookie{Name:messengerPreferenceCookie,Value:"1",Path:"/",Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode,MaxAge:30*24*60*60})
	log.Print("telegram_oidc stage=verified_handoff")
	http.Redirect(w,r,"/?owpg_verified=1",http.StatusSeeOther)
}
func (b *TelegramBridge) exchange(ctx context.Context,code,verifier,nonce string)(tgVerifiedProfile,error) {
	form:=url.Values{"grant_type":{"authorization_code"},"code":{code},"redirect_uri":{b.origin+"/auth/callback"},"client_id":{b.id},"code_verifier":{verifier}}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,telegramIssuer+"/token",strings.NewReader(form.Encode()))
	if err!=nil{return tgVerifiedProfile{},errors.New("TG03_request")}
	req.SetBasicAuth(b.id,b.secret);req.Header.Set("Content-Type","application/x-www-form-urlencoded")
	resp,err:=b.httpClient.Do(req)
	if err!=nil{return tgVerifiedProfile{},errors.New("TG04_token_network")};defer resp.Body.Close()
	var result struct {IDToken string `json:"id_token"`}
	if resp.StatusCode!=200 {return tgVerifiedProfile{},errors.New("TG05_token_http_"+strconv.Itoa(resp.StatusCode))}
	if json.NewDecoder(io.LimitReader(resp.Body,65536)).Decode(&result)!=nil||result.IDToken=="" {return tgVerifiedProfile{},errors.New("TG06_token_response")}
	return b.verify(ctx,result.IDToken,nonce)
}
type tgJWK struct { Kty, Kid, Alg, Use, N, E string }
func (b *TelegramBridge) verify(ctx context.Context,token,nonce string)(tgVerifiedProfile,error) {
	bad:=errors.New("TG07_token_format")
	if len(token)>32768{return tgVerifiedProfile{},bad}
	p:=strings.Split(token,".");if len(p)!=3{return tgVerifiedProfile{},bad}
	h,err:=base64.RawURLEncoding.DecodeString(p[0]);if err!=nil{return tgVerifiedProfile{},bad}
	var header struct {Alg,Kid string; Crit []string}
	if json.Unmarshal(h,&header)!=nil||header.Alg!="RS256"||header.Kid==""||len(header.Crit)>0{return tgVerifiedProfile{},errors.New("TG08_signing_algorithm")}
	req,err:=http.NewRequestWithContext(ctx,http.MethodGet,telegramIssuer+"/.well-known/jwks.json",nil);if err!=nil{return tgVerifiedProfile{},errors.New("TG09_jwks_request")}
	resp,err:=b.httpClient.Do(req);if err!=nil{return tgVerifiedProfile{},errors.New("TG10_jwks_network")};defer resp.Body.Close()
	var set struct {Keys []tgJWK `json:"keys"`}
	if resp.StatusCode!=200||json.NewDecoder(io.LimitReader(resp.Body,262144)).Decode(&set)!=nil{return tgVerifiedProfile{},errors.New("TG11_jwks_response")}
	signature,err:=base64.RawURLEncoding.DecodeString(p[2]);if err!=nil{return tgVerifiedProfile{},bad}
	digest:=sha256.Sum256([]byte(p[0]+"."+p[1]))
	verified:=false
	for _,k:=range set.Keys {
		if k.Kid!=header.Kid||k.Kty!="RSA"||(k.Alg!=""&&k.Alg!="RS256")||(k.Use!=""&&k.Use!="sig"){continue}
		n,ne:=base64.RawURLEncoding.DecodeString(k.N);e,ee:=base64.RawURLEncoding.DecodeString(k.E)
		if ne!=nil||ee!=nil||len(e)==0||len(e)>4{continue}
		exponent:=new(big.Int).SetBytes(e)
		if !exponent.IsInt64()||exponent.Int64()<3||exponent.Int64()>2147483647{continue}
		pub:=rsa.PublicKey{N:new(big.Int).SetBytes(n),E:int(exponent.Int64())}
		if pub.N.BitLen()<2048||pub.N.BitLen()>8192{continue}
		if rsa.VerifyPKCS1v15(&pub,crypto.SHA256,digest[:],signature)==nil{verified=true;break}
	}
	if !verified{return tgVerifiedProfile{},errors.New("TG12_signature")}
	payload,err:=base64.RawURLEncoding.DecodeString(p[1]);if err!=nil{return tgVerifiedProfile{},bad}
	var claims struct {
		Iss string `json:"iss"`
		Aud json.RawMessage `json:"aud"`
		Sub string `json:"sub"`
		Exp int64 `json:"exp"`
		Iat int64 `json:"iat"`
		Nonce string `json:"nonce"`
		Phone string `json:"phone_number"`
		PhoneVerified bool `json:"phone_number_verified"`
		Name string `json:"name"`
		GivenName string `json:"given_name"`
		FamilyName string `json:"family_name"`
		Username string `json:"preferred_username"`
		Picture string `json:"picture"`
	}
	if json.Unmarshal(payload,&claims)!=nil{return tgVerifiedProfile{},bad}
	var aud string
	if json.Unmarshal(claims.Aud,&aud)!=nil {
		var a []string;if json.Unmarshal(claims.Aud,&a)!=nil||len(a)!=1{return tgVerifiedProfile{},bad};aud=a[0]
	}
	now:=time.Now().Unix()
	if claims.Iss!=telegramIssuer||aud!=b.id||claims.Sub==""||claims.Exp<=now||claims.Iat<=0||claims.Iat>now+60||claims.Iat<now-600{return tgVerifiedProfile{},errors.New("TG13_token_claims")}
	if !tgEqual(claims.Nonce,nonce){return tgVerifiedProfile{},errors.New("TG14_nonce")}
	if !claims.PhoneVerified||strings.TrimSpace(claims.Phone)==""{return tgVerifiedProfile{},errors.New("TG15_phone_consent")}
	phone:=domain.NormalizePhone("+"+strings.TrimPrefix(strings.TrimSpace(claims.Phone),"+"))
	if phone=="" {return tgVerifiedProfile{},errors.New("TG16_phone_format")}
	log.Print("telegram_oidc stage=phone_verified")
	first:=cleanTelegramName(claims.GivenName,70)
	if first=="" {first=cleanTelegramName(claims.Name,70)}
	return tgVerifiedProfile{Phone:phone,FirstName:first,LastName:cleanTelegramName(claims.FamilyName,64),Username:cleanTelegramUsername(claims.Username),PictureURL:allowedTelegramPhoto(claims.Picture),Subject:claims.Sub},nil
}

// Deliver accepts only server-generated OwpenGram login codes. The verified
// phone must match exactly; no code is returned to anonymous HTTP clients.
func (b *TelegramBridge) Deliver(_ context.Context,r otpdelivery.Request)(otpdelivery.Result,error) {
	now:=time.Now()
	reject:=&otpdelivery.RejectedError{StatusCode:403,Code:"TELEGRAM_VERIFICATION_REQUIRED"}
	if r.Validate(now)!=nil||r.Channel!=otpdelivery.ChannelSMS||r.Purpose!=otpdelivery.PurposeLoginSMS||r.LoginChallenge==""{return otpdelivery.Result{},reject}
	phone:=domain.NormalizePhone(r.Recipient)
	if phone==""{return otpdelivery.Result{},reject}
	b.mu.Lock();defer b.mu.Unlock()
	b.cleanup(now)
	for _,s:=range b.sessions {
		if s.phone!=phone||s.handoffUsed{continue}
		if s.deliveryID!=r.DeliveryID {
			s.code=r.Code;s.deliveryID=r.DeliveryID;s.loginChallenge=r.LoginChallenge;s.codeExpires=r.ExpiresAt
			log.Print("telegram_oidc stage=local_code_ready")
			if s.codeExpires.After(s.expires){s.codeExpires=s.expires}
		}
		return otpdelivery.Result{ProviderMessageID:r.DeliveryID},nil
	}
	return otpdelivery.Result{},reject
}


// verifiedHandoff never returns a Telegram token. The only code it can
// release belongs to OwpenGram's own pending login challenge, and only to
// the HTTPS browser session whose phone was verified by Telegram OIDC.
func (b *TelegramBridge) verifiedHandoff(w http.ResponseWriter,r *http.Request) {
 w.Header().Set("Cache-Control","no-store, private")
 w.Header().Set("Pragma","no-cache")
 w.Header().Set("Content-Type","application/json; charset=utf-8")
 w.Header().Set("X-Content-Type-Options","nosniff")
 w.Header().Set("Referrer-Policy","no-referrer")
 if r.Method!=http.MethodPost || r.Header.Get("Origin")!=b.origin || r.Header.Get("X-OwpenGram-Login")!="1" {
  w.WriteHeader(http.StatusForbidden)
  return
 }
 var input struct { Challenge string `json:"challenge"`; Phone string `json:"phone"` }
 if r.URL.Path=="/auth/code" {
  if err:=json.NewDecoder(http.MaxBytesReader(w,r.Body,2048)).Decode(&input);err!=nil||len(input.Challenge)==0||len(input.Challenge)>256 {
   w.WriteHeader(http.StatusBadRequest);return
  }
 }
 b.mu.Lock()
 defer b.mu.Unlock()
 now:=time.Now()
 b.cleanup(now)
 s:=b.sessions[tgToken(r)]
 if s==nil || s.phone=="" || s.handoffUsed {
  log.Print("telegram_oidc stage=handoff_session_unavailable")
  w.WriteHeader(http.StatusUnauthorized)
  return
 }
 if r.URL.Path=="/auth/verified" {
  log.Print("telegram_oidc stage=verified_browser_ready")
  _=json.NewEncoder(w).Encode(map[string]any{"phone":s.phone,"first_name":s.profile.FirstName,"last_name":s.profile.LastName,"username":s.profile.Username,"has_picture":s.profile.PictureURL!=""})
  return
 }
 if domain.NormalizePhone(input.Phone)!=s.phone || !tgEqual(s.loginChallenge,input.Challenge) || s.code=="" || !s.codeExpires.After(now) {
  w.WriteHeader(http.StatusConflict)
  return
 }
 code:=s.code
 s.handoffUsed=true
 s.code=""
 s.loginChallenge=""
 _=json.NewEncoder(w).Encode(map[string]string{"code":code})
 log.Print("telegram_oidc stage=owpengram_challenge_delivered")
}
