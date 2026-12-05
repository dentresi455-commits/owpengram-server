// Same-origin, one-time handoff from official Telegram OIDC to the
// existing OwpenGram MTProto authentication state machine. Never accesses
// Telegram passwords, Telegram login codes or Telegram session keys.
async function post(path,body) {
 const response=await fetch(path,{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",headers:{"Content-Type":"application/json","X-OwpenGram-Login":"1"},body:JSON.stringify(body||{})});
 if(!response.ok)throw Error("HANDOFF_"+response.status);
 return response.json();
}
function removeFlag(){
 const url=new URL(location.href);
 url.searchParams.delete("owpg_verified");
 history.replaceState(history.state,"",url.pathname+url.search+url.hash);
}
export async function finishVerifiedLogin(current,managers){
 if(current._==="authStateSignedIn"){removeFlag();return current}
 let next=current;
 const info=document.createElement("div");
 info.setAttribute("role","status");
 info.textContent="OwpenGram — tasdiqlangan hisobga kirilmoqda…";
 Object.assign(info.style,{position:"fixed",inset:"0",display:"grid",placeItems:"center",zIndex:"10000",background:"#fff",color:"#2481cc",font:"600 16px system-ui",textAlign:"center",padding:"24px"});
 document.body.append(info);
 try {
  const verified=await post("/auth/verified");
  if(!/^[0-9]{7,15}$/.test(verified.phone))throw Error("INVALID_VERIFIED_PHONE");
  const phone="+"+verified.phone;
  const sent=await managers.appAccountManager.sendCode(phone);
  if(sent._==="auth.sentCodeSuccess" && sent.authorization?._==="auth.authorization"){
   await managers.apiManager.setUser(sent.authorization.user);
   next={_:"authStateSignedIn"};
  } else if(sent._==="auth.sentCode" && typeof sent.phone_code_hash==="string"){
   const payload={...sent,phone_number:phone};
   if(sent.type?._==="auth.sentCodeTypeSetUpEmailRequired"){
    next={_:"authStateEmailSetup",phone_number:phone,phone_code_hash:sent.phone_code_hash};
   } else {
    next={_:"authStateAuthCode",sentCode:payload};
    // Save the normal pending state before attempting the exact local code.
    await managers.appStateManager.pushToState("authState",next);
    const delivered=await post("/auth/code",{challenge:sent.phone_code_hash,phone});
    if(!/^[0-9]{4,10}$/.test(delivered.code))throw Error("INVALID_LOCAL_CODE");
    try{
     const result=await managers.appAccountManager.signIn({phone_number:phone,phone_code_hash:sent.phone_code_hash,phone_code:delivered.code});
     if(result._==="auth.authorization"){
      await managers.apiManager.setUser(result.user);
      next={_:"authStateSignedIn"};
     }else if(result._==="auth.authorizationSignUpRequired"){
      next={_:"authStateSignUp",authCode:{phone_number:phone,phone_code_hash:sent.phone_code_hash}};
     }else throw Error("UNEXPECTED_LOCAL_AUTH_RESULT");
    }catch(error){
     if(error?.type==="SESSION_PASSWORD_NEEDED")next={_:"authStatePassword"};
     else throw Error("LOCAL_SIGN_IN_FAILED");
    }
   }
  } else throw Error("UNEXPECTED_LOCAL_CODE_RESPONSE");
  await managers.appStateManager.pushToState("authState",next);
 }catch{
  // Existing native auth card remains usable; never fabricate authorization.
  console.warn("OwpenGram login handoff incomplete; retry Telegram verification.");
 }finally{
  removeFlag();
  info.remove();
 }
 return next;
}
