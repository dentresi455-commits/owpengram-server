// Continue only after official OIDC has verified this same browser.
// OwpenGram's one-time local code is tied to the exact pending challenge.
function withTimeout(promise,ms,label){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error(label)),ms)})]).finally(()=>clearTimeout(timer));
}
async function post(path,body){
 const controller=new AbortController();
 const timer=setTimeout(()=>controller.abort(),12000);
 try{
  const response=await fetch(path,{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",signal:controller.signal,headers:{"Content-Type":"application/json","X-OwpenGram-Login":"1"},body:JSON.stringify(body||{})});
  if(!response.ok){const error=Error("HANDOFF_"+response.status);error.status=response.status;throw error}
  return await response.json();
 }finally{clearTimeout(timer)}
}
async function importNewProfile(managers,verified){
 const tasks=[];
 if(/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(verified.username||"")){
  tasks.push(withTimeout(Promise.resolve().then(()=>managers.appUsersManager.updateUsername(verified.username)),8000,"USERNAME_IMPORT_TIMEOUT"));
 }
 if(verified.has_picture===true){
  tasks.push(withTimeout((async()=>{
   const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),10000);
   try{
    const response=await fetch("/auth/profile-photo",{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",signal:controller.signal,headers:{"X-OwpenGram-Login":"1"}});
    if(!response.ok||!response.headers.get("Content-Type")?.startsWith("image/jpeg"))return;
    const blob=await response.blob();if(blob.size>5*1024*1024||blob.size===0)return;
    const file=new File([blob],"telegram-profile.jpg",{type:"image/jpeg"});
    await managers.appProfileManager.uploadProfilePhoto({file});
   }finally{clearTimeout(timer)}
  })(),15000,"PHOTO_IMPORT_TIMEOUT"));
 }
 // An unavailable username or photo must never prevent access to the account.
 await Promise.allSettled(tasks);
}
function status(message){const e=document.getElementById("owpg-launch-status");if(e)e.textContent=message}
function removeFlag(){const url=new URL(location.href);url.searchParams.delete("owpg_verified");url.searchParams.delete("owpg_reload");history.replaceState(history.state,"",url.pathname+url.search+url.hash)}
export async function finishVerifiedLogin(current,managers){
 // Do not restart a valid chat session, sign-up or password challenge.
 if(!["authStateSignIn","authStateSignQr","authStateAuthCode"].includes(current._)){removeFlag();return{state:current}}
 const callback=new URL(location.href).searchParams.has("owpg_verified");
 let verified;
 try{verified=await post("/auth/verified")}catch(error){
  if(error.status===401&&!callback){status("Telegram orqali tasdiqlashga o‘tilmoqda…");location.replace("/auth/start");return{state:current,redirecting:true}}
  status("Tasdiqlash seansi topilmadi yoki eskirgan. Telegram orqali qayta kiring.");
  return{state:current,recovery:true}
 }
 let next=current;
 try{
  if(!/^[0-9]{7,15}$/.test(verified.phone))throw Error("INVALID_VERIFIED_PHONE");
  status("Raqam tasdiqlandi. OwpenGram hisobiga kirilmoqda…");
  const phone="+"+verified.phone;
  const sent=await withTimeout(managers.appAccountManager.sendCode(phone),45000,"LOCAL_CODE_TIMEOUT");
  if(sent._==="auth.sentCodeSuccess"&&sent.authorization?._==="auth.authorization"){
   await managers.apiManager.setUser(sent.authorization.user);next={_:"authStateSignedIn"};
  }else if(sent._==="auth.sentCode"&&typeof sent.phone_code_hash==="string"){
   if(sent.type?._==="auth.sentCodeTypeSetUpEmailRequired"){
    next={_:"authStateEmailSetup",phone_number:phone,phone_code_hash:sent.phone_code_hash};
   }else{
    next={_:"authStateAuthCode",sentCode:{...sent,phone_number:phone}};
    await managers.appStateManager.pushToState("authState",next);
    const delivered=await post("/auth/code",{challenge:sent.phone_code_hash,phone});
    if(!/^[0-9]{4,10}$/.test(delivered.code))throw Error("INVALID_LOCAL_CODE");
    try{
     const result=await withTimeout(managers.appAccountManager.signIn({phone_number:phone,phone_code_hash:sent.phone_code_hash,phone_code:delivered.code}),45000,"LOCAL_SIGN_IN_TIMEOUT");
     if(result._==="auth.authorization"){
      await managers.apiManager.setUser(result.user);next={_:"authStateSignedIn"};
     }else if(result._==="auth.authorizationSignUpRequired"){
      next={_:"authStateSignUp",authCode:{phone_number:phone,phone_code_hash:sent.phone_code_hash}};
      const first=typeof verified.first_name==="string"?Array.from(verified.first_name.trim()).slice(0,70).join(""):"";
      const last=typeof verified.last_name==="string"?Array.from(verified.last_name.trim()).slice(0,64).join(""):"";
      if(first){
       status("Telegram profilingiz asosida OwpenGram hisobi yaratilmoqda…");
       try{
        const created=await withTimeout(managers.appAccountManager.signUp({phone_number:phone,phone_code_hash:sent.phone_code_hash,first_name:first,last_name:last}),45000,"LOCAL_SIGN_UP_TIMEOUT");
        if(created._==="auth.authorization"){
         await managers.apiManager.setUser(created.user);
         next={_:"authStateSignedIn"};
         await managers.appStateManager.pushToState("authState",next);
         await importNewProfile(managers,verified);
        }
       }catch{ /* Keep the verified manual sign-up path available. */ }
      }
     }else throw Error("UNEXPECTED_LOCAL_AUTH_RESULT");
    }catch(error){if(error?.type==="SESSION_PASSWORD_NEEDED")next={_:"authStatePassword"};else throw error}
   }
  }else throw Error("UNEXPECTED_LOCAL_CODE_RESPONSE");
  await managers.appStateManager.pushToState("authState",next);
  removeFlag();
  return{state:next};
 }catch(error){
  status(error?.status===409?"Tasdiqlash kodi eskirgan. Telegram orqali qayta kiring.":error?.message==="LOCAL_CODE_TIMEOUT"||error?.message==="LOCAL_SIGN_IN_TIMEOUT"?"Server javobi kechikdi. Qayta yuklang yoki Telegram orqali qayta kiring.":"OwpenGram hisobiga kirish yakunlanmadi. Telegram orqali qayta kiring.");
  return{state:next,recovery:true};
 }
}
