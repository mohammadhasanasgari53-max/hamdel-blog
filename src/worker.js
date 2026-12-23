const securityHeaders={"x-content-type-options":"nosniff","referrer-policy":"strict-origin-when-cross-origin","permissions-policy":"camera=(), microphone=(), geolocation=()","x-frame-options":"DENY","cross-origin-opener-policy":"same-origin","strict-transport-security":"max-age=31536000"};
const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...securityHeaders,...headers}});
const cookieName="__Host-hb_session";
const uid=()=>crypto.randomUUID();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const hash=async s=>b64(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s)));
const passwordHash=async password=>{
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt,iterations:100000,hash:"SHA-256"},key,256);
 return "pbkdf2$100000$"+b64(salt)+"$"+b64(bits);
};
const verifyPassword=async(password,stored)=>{
 try{
  const [kind,rounds,salt,digest]=stored.split("$");
  if(kind!=="pbkdf2"||Number(rounds)!==100000)return false;
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64(salt),iterations:100000,hash:"SHA-256"},key,256);
  const a=unb64(digest),b=new Uint8Array(bits);
  return a.length===b.length&&a.every((v,i)=>v===b[i]);
 }catch{return false}
};
const MAX_JSON_BODY_BYTES=262144;
const readBody=async req=>{
 const declared=Number(req.headers.get("content-length")||0);
 if(declared>MAX_JSON_BODY_BYTES)throw new RangeError("request_body_too_large");
 const raw=await req.text();
 if(new TextEncoder().encode(raw).byteLength>MAX_JSON_BODY_BYTES)throw new RangeError("request_body_too_large");
 try{return JSON.parse(raw)}catch{return null}
};
const clean=(v,max)=>typeof v==="string"?v.trim().slice(0,max):"";
const cookie=(req,name)=>((req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="))||"").slice(name.length+1);
const sessionCookie=(token,maxAge)=>cookieName+"="+token+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+maxAge;
const clearCookie=()=>cookieName+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
const requireOrigin=(req,url)=>req.headers.get("Origin")===url.origin;
async function currentUser(req,env){
 const token=cookie(req,cookieName);if(!token)return null;
 const tokenHash=await hash(token);
 const row=await env.DB.prepare("SELECT u.id,u.username,u.display_name,u.email,u.bio,u.role,(SELECT sr.role_key FROM staff_roles sr WHERE sr.user_id=u.id) AS staff_role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(tokenHash,new Date().toISOString()).first();
 return row||null;
}
const publicUser=u=>({id:u.id,username:u.username,display_name:u.display_name,bio:u.bio||"",role:u.role,staff_role:u.staff_role||null});
const adminUser=u=>u&&u.role==="admin";
const hasStaffPermission=(u,permission)=>!!u&&(u.role==="admin"||(u.staff_role==="editor"&&permission==="posts.manage")||(u.staff_role==="moderator"&&(permission==="comments.moderate"||permission==="reports.moderate")));
async function auditAdmin(env,actor,action,entityType,entityId,details={}){await env.DB.prepare("INSERT INTO admin_audit_logs(id,actor_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?,?)").bind(uid(),actor?.id||null,action,entityType,entityId||"",JSON.stringify(details)).run();}
async function saveTaxonomy(postId,categoryId,tags,env){
 const statements=[
  env.DB.prepare("DELETE FROM post_categories WHERE post_id=?").bind(postId),
  env.DB.prepare("DELETE FROM post_tags WHERE post_id=?").bind(postId)
 ];
 if(categoryId) statements.push(env.DB.prepare("INSERT INTO post_categories(post_id,category_id) SELECT ?,id FROM categories WHERE id=?").bind(postId,categoryId));
 const cleanTags=[...new Set((Array.isArray(tags)?tags:[]).map(x=>clean(x,32).replace(/[,#]/g,"")).filter(Boolean))].slice(0,8);
 for(const name of cleanTags){
  const slug=slugify(name);
  statements.push(env.DB.prepare("INSERT OR IGNORE INTO tags(id,name,slug) VALUES(?,?,?)").bind(uid(),name,slug));
  statements.push(env.DB.prepare("INSERT OR IGNORE INTO post_tags(post_id,tag_id) SELECT ?,id FROM tags WHERE slug=?").bind(postId,slug));
 }
 await env.DB.batch(statements);
}
const slugify=s=>s.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[^\p{L}\p{N}]+/gu,"-").replace(/^-|-$/g,"").slice(0,70)||"post";
const SEARCH_CHAR_REPLACEMENTS=[["ي","ی"],["ى","ی"],["ك","ک"],["ة","ه"],["ۀ","ه"],["أ","ا"],["إ","ا"],["آ","ا"],["ٱ","ا"],["ؤ","و"],["ئ","ی"],["ـ",""],["‌"," "],["ً",""],["ٌ",""],["ٍ",""],["َ",""],["ُ",""],["ِ",""],["ّ",""],["ْ",""],["ٰ",""]];
const normalizeSearch=value=>String(value??"").normalize("NFKC").toLowerCase().replace(/[\u064B-\u065F\u0670\u0640]/g,"").replace(/[يى]/g,"ی").replace(/ك/g,"ک").replace(/[ةۀ]/g,"ه").replace(/[إأآٱ]/g,"ا").replace(/ؤ/g,"و").replace(/ئ/g,"ی").replace(/[\s\u200c]+/g," ").trim();
const searchColumn=column=>SEARCH_CHAR_REPLACEMENTS.reduce((expression,pair)=>"REPLACE("+expression+",'"+pair[0]+"','"+pair[1]+"')","LOWER(COALESCE("+column+",''))");

async function rateAllowed(env,key,limit=5,windowSeconds=600){
 const now=Math.floor(Date.now()/1000),window=windowSeconds;
 const r=await env.DB.prepare("INSERT INTO rate_limits(bucket,hits,window_started) VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET hits=CASE WHEN window_started<=? THEN 1 ELSE hits+1 END,window_started=CASE WHEN window_started<=? THEN excluded.window_started ELSE window_started END WHERE window_started<=? OR hits<?").bind(key,now,now-window,now-window,now-window,limit).run();
 return (r.meta?.changes||0)>0;
}
async function sendMail(env,to,subject,html){
 if(!env.RESEND_API_KEY||!env.EMAIL_FROM)return false;
 try{
  const response=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"authorization":"Bearer "+env.RESEND_API_KEY,"content-type":"application/json"},body:JSON.stringify({from:env.EMAIL_FROM,to:[to],subject,html})});
  if(!response.ok)console.warn("Email provider request failed with status",response.status);
  return response.ok;
 }catch(error){
  console.warn("Email provider request failed");
  return false;
 }
}
async function issueEmailToken(env,user,purpose){
 const raw=b64(crypto.getRandomValues(new Uint8Array(32))),tokenHash=await hash(raw),id=uid();
 const expires=new Date(Date.now()+3600000).toISOString();
 await env.DB.batch([
  env.DB.prepare("DELETE FROM email_tokens WHERE user_id=? AND purpose=?").bind(user.id,purpose),
  env.DB.prepare("INSERT INTO email_tokens(id,user_id,token_hash,purpose,expires_at) VALUES(?,?,?,?,?)").bind(id,user.id,tokenHash,purpose,expires)
 ]);
 return raw;
}

async function createSession(userId,env){
 const token=b64(crypto.getRandomValues(new Uint8Array(32)));
 const expires=new Date(Date.now()+1000*60*60*24*14).toISOString();
 await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await hash(token),userId,expires).run();
 return token;
}
export default {async scheduled(controller,env,ctx){if(!env.DB)return;const now=new Date().toISOString(),epoch=Math.floor(Date.now()/1000);await env.DB.batch([env.DB.prepare("UPDATE posts SET status='published',published_at=COALESCE(published_at,?),updated_at=? WHERE status='draft' AND scheduled_at IS NOT NULL AND scheduled_at<=?").bind(now,now,now),env.DB.prepare("DELETE FROM sessions WHERE expires_at<=?").bind(now),env.DB.prepare("DELETE FROM email_tokens WHERE expires_at<=?").bind(now),env.DB.prepare("DELETE FROM rate_limits WHERE window_started<?").bind(epoch-86400)]);},async fetch(request,env){
 const url=new URL(request.url),path=url.pathname,method=request.method;
 let stage="request";
 try{
  if(path==="/robots.txt"&&method==="GET"){
   return new Response(["User-agent: *","Allow: /","Disallow: /api/","Sitemap: "+url.origin+"/sitemap.xml",""].join("\n"),{headers:{"content-type":"text/plain; charset=utf-8","cache-control":"public, max-age=3600",...securityHeaders}});
  }
  if(path==="/sitemap.xml"&&method==="GET"){
   if(!env.DB)return new Response("Sitemap temporarily unavailable",{status:503,headers:securityHeaders});
   const result=await env.DB.prepare("SELECT slug,updated_at,published_at FROM posts WHERE status='published' ORDER BY published_at DESC LIMIT 5000").all();
   const escapeXml=value=>String(value??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&apos;");
   const entries=(result.results||[]).map(post=>"<url><loc>"+escapeXml(url.origin+"/post/"+encodeURIComponent(post.slug))+"</loc>"+(post.updated_at||post.published_at?"<lastmod>"+escapeXml(new Date(post.updated_at||post.published_at).toISOString())+"</lastmod>":"")+"</url>").join("");
   const xml='<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>'+escapeXml(url.origin+'/')+'</loc></url>'+entries+'</urlset>';
   return new Response(xml,{headers:{"content-type":"application/xml; charset=utf-8","cache-control":"public, max-age=300",...securityHeaders}});
  }
  const seoPostMatch=path.match(/^\/post\/([^/]+)\/?$/);
  if(seoPostMatch&&method==="GET"){
   if(!env.DB||!env.ASSETS)return new Response("Page unavailable",{status:503,headers:securityHeaders});
   const slug=decodeURIComponent(seoPostMatch[1]);
   const post=await env.DB.prepare("SELECT p.title,p.excerpt,p.body,p.language,p.updated_at,p.published_at,p.cover_url,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.slug=? AND p.status='published'").bind(slug).first();
   if(!post)return new Response("نوشته پیدا نشد.",{status:404,headers:{"content-type":"text/plain; charset=utf-8",...securityHeaders}});
   const asset=await env.ASSETS.fetch(new Request(new URL("/",url),request));
   if(!asset.ok)return asset;
   const esc=value=>String(value??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
   const title=esc(post.title+" | فناوری بلاگ");
   const description=esc((post.excerpt||post.body||"").replace(/\s+/g," ").slice(0,200));
   const canonical=url.origin+"/post/"+encodeURIComponent(slug);
   let html=await asset.text();
   html=html.replace(/<title>[\s\S]*?<\/title>/i,"<title>"+title+"</title>");
   html=html.replace(/<meta name="description"[^>]*>/i,'<meta name="description" content="'+description+'">');
   html=html.replace(/<meta property="og:title"[^>]*>/i,'<meta property="og:title" content="'+title+'">');
   html=html.replace(/<meta property="og:description"[^>]*>/i,'<meta property="og:description" content="'+description+'">');
   const image=String(post.cover_url||"").startsWith("https://")?'<meta property="og:image" content="'+esc(post.cover_url)+'">':"";
   html=html.replace("</head>",'<link rel="canonical" href="'+esc(canonical)+'"><meta property="og:url" content="'+esc(canonical)+'"><meta property="og:type" content="article">'+image+"</head>");
   const headers=new Headers(asset.headers);for(const [name,value] of Object.entries(securityHeaders))headers.set(name,value);
   headers.set("content-type","text/html; charset=utf-8");headers.set("cache-control","public, max-age=120");
   headers.set("content-security-policy","default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' https: data:; style-src 'self'; script-src 'self'; connect-src 'self'; upgrade-insecure-requests");
   return new Response(html,{status:200,headers});
  }
  if(path==="/api/health"&&method==="GET")return json({ok:true,service:"Technology Blog API",version:"1.3.0"});
  if(path==="/api/config"&&method==="GET"){let settings={};if(env.DB){const r=await env.DB.prepare("SELECT key,value FROM app_settings WHERE key IN ('site_title_fa','site_title_en','site_description_fa','site_description_en','site_announcement_fa','site_announcement_en','public_registration_enabled')").all();for(const row of r.results||[])settings[row.key]=row.value;}return json({...settings,registration_enabled:env.PUBLIC_REGISTRATION_ENABLED!=="false"&&settings.public_registration_enabled!=="false"});}
  if(path.startsWith("/api/")){
   if(!env.DB)return json({error:"Database is not configured"},503);
   if(["POST","PUT","PATCH","DELETE"].includes(method)&&!requireOrigin(request,url))return json({error:"Invalid request origin"},403);
   if(path==="/api/auth/register"&&method==="POST"){
    const registrationSetting=await env.DB.prepare("SELECT value FROM app_settings WHERE key='public_registration_enabled'").first();if(env.PUBLIC_REGISTRATION_ENABLED==="false"||registrationSetting?.value==="false")return json({error:"ثبت‌نام عمومی موقتاً توسط مدیر سایت غیرفعال شده است."},403);
    if(!await rateAllowed(env,"register:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),5,3600))return json({error:"تعداد درخواست‌های ثبت‌نام زیاد است. بعداً تلاش کن."},429);
    stage="register:read-body";
    const d=await readBody(request);if(!d)return json({error:"Invalid JSON"},400);
    const username=clean(d.username,30).toLowerCase(),display=clean(d.display_name,60),email=clean(d.email,190).toLowerCase(),password=typeof d.password==="string"?d.password:"";
    if(!/^[a-z0-9_]{3,30}$/.test(username))return json({error:"نام کاربری باید ۳ تا ۳۰ حرف انگلیسی، عدد یا زیرخط باشد."},400);
    if(!display||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<12||password.length>128)return json({error:"نام نمایشی، ایمیل معتبر و گذرواژه ۱۲ تا ۱۲۸ کاراکتری لازم است."},400);
    stage="register:check-duplicate";
    const exists=await env.DB.prepare("SELECT id FROM users WHERE username=? OR email=?").bind(username,email).first();
    if(exists)return json({error:"این نام کاربری یا ایمیل قبلاً ثبت شده است."},409);
    stage="register:password-hash";
    const id=uid(),pw=await passwordHash(password);
    // Prepare the session before writing anything, then insert both records atomically.
    // This prevents an account being created without a usable login session.
    stage="register:prepare-session";
    const token=b64(crypto.getRandomValues(new Uint8Array(32)));
    const tokenHash=await hash(token);
    const expires=new Date(Date.now()+1000*60*60*24*14).toISOString();
    stage="register:insert-account-and-session";
    try{
     await env.DB.batch([
      env.DB.prepare("INSERT INTO users(id,username,display_name,email,password_hash) VALUES(?,?,?,?,?)").bind(id,username,display,email,pw),
      env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(tokenHash,id,expires)
     ]);
    }catch(error){
     const message=String(error?.message||"").toLowerCase();
     if(message.includes("unique")||message.includes("constraint")){
      return json({error:"این نام کاربری یا ایمیل قبلاً ثبت شده است."},409);
     }
     throw error;
    }
    stage="register:complete";
    return json({user:{id,username,display_name:display,bio:"",role:"author"}},201,{"set-cookie":sessionCookie(token,1209600)});
   }
   if(path==="/api/auth/login"&&method==="POST"){
    if(!await rateAllowed(env,"login:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),8,900))return json({error:"تلاش‌های ورود بیش از حد مجاز است. کمی بعد تلاش کن."},429);
    const d=await readBody(request);if(!d)return json({error:"Invalid JSON"},400);
    const identity=clean(d.identity,190).toLowerCase(),password=typeof d.password==="string"?d.password:"";
    const user=await env.DB.prepare("SELECT * FROM users WHERE username=? OR email=?").bind(identity,identity).first();
    if(!user||!(await verifyPassword(password,user.password_hash)))return json({error:"نام کاربری یا گذرواژه نادرست است."},401);
    const token=await createSession(user.id,env);
    return json({user:publicUser(user)},200,{"set-cookie":sessionCookie(token,1209600)});
   }

   if(path==="/api/auth/verify-email/request"&&method==="POST"){
    if(!env.RESEND_API_KEY||!env.EMAIL_FROM)return json({error:"سرویس ارسال ایمیل هنوز توسط مدیر سایت پیکربندی نشده است."},503);
    const d=await readBody(request),email=clean(d?.email,190).toLowerCase();
    if(!email)return json({error:"ایمیل معتبر لازم است."},400);
    if(!await rateAllowed(env,"verify:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),4))return json({error:"درخواست‌های زیادی ثبت شده است."},429);
    const target=await env.DB.prepare("SELECT id,email,email_verified FROM users WHERE email=?").bind(email).first();
    if(target&&!target.email_verified){const token=await issueEmailToken(env,target,"verify_email"),link=url.origin+"/#verify="+encodeURIComponent(token),sent=await sendMail(env,target.email,"تأیید ایمیل فناوری بلاگ",'<p>برای تأیید ایمیل روی <a href="'+link+'">این پیوند</a> بزنید. اعتبار: یک ساعت.</p>');if(!sent)await env.DB.prepare("DELETE FROM email_tokens WHERE user_id=? AND purpose='verify_email'").bind(target.id).run();}
    return json({ok:true,message:"درخواست بررسی شد. اگر حسابی با این ایمیل وجود داشته باشد و ارسال ایمیل موفق باشد، پیام مربوط ارسال می‌شود. در صورت دریافت نکردن پیام، با مدیر سایت تماس بگیر."});
   }
   if(path==="/api/auth/verify-email"&&method==="POST"){
    if(!await rateAllowed(env,"verify-complete:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),10,900))return json({error:"تعداد تلاش‌های تأیید ایمیل بیش از حد مجاز است. بعداً دوباره تلاش کن."},429);
    const d=await readBody(request),token=clean(d?.token,100),tokenHash=await hash(token),now=new Date().toISOString();
    const results=await env.DB.batch([
     env.DB.prepare("UPDATE users SET email_verified=1 WHERE id=(SELECT user_id FROM email_tokens WHERE token_hash=? AND purpose='verify_email' AND expires_at>?)").bind(tokenHash,now),
     env.DB.prepare("DELETE FROM email_tokens WHERE token_hash=? AND purpose='verify_email' AND expires_at>?").bind(tokenHash,now)
    ]);
    if(!(results?.[0]?.meta?.changes>0))return json({error:"پیوند تأیید منقضی یا نامعتبر است."},400);
    return json({ok:true,message:"ایمیل با موفقیت تأیید شد."});
   }
   if(path==="/api/auth/password-reset/request"&&method==="POST"){
    if(!env.RESEND_API_KEY||!env.EMAIL_FROM)return json({error:"سرویس ارسال ایمیل هنوز توسط مدیر سایت پیکربندی نشده است."},503);
    const d=await readBody(request),email=clean(d?.email,190).toLowerCase();
    if(!email)return json({error:"ایمیل معتبر لازم است."},400);
    if(!await rateAllowed(env,"reset:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),4))return json({error:"درخواست‌های زیادی ثبت شده است."},429);
    const target=await env.DB.prepare("SELECT id,email FROM users WHERE email=?").bind(email).first();
    if(target){const token=await issueEmailToken(env,target,"reset_password"),link=url.origin+"/#reset="+encodeURIComponent(token),sent=await sendMail(env,target.email,"بازیابی گذرواژه فناوری بلاگ",'<p>برای تعیین گذرواژه تازه روی <a href="'+link+'">این پیوند</a> بزنید. اعتبار: یک ساعت.</p>');if(!sent)await env.DB.prepare("DELETE FROM email_tokens WHERE user_id=? AND purpose='reset_password'").bind(target.id).run();}
    return json({ok:true,message:"درخواست بررسی شد. اگر حسابی با این ایمیل وجود داشته باشد و ارسال ایمیل موفق باشد، پیام مربوط ارسال می‌شود. در صورت دریافت نکردن پیام، با مدیر سایت تماس بگیر."});
   }
   if(path==="/api/auth/password-reset/complete"&&method==="POST"){
    if(!await rateAllowed(env,"reset-complete:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),10,900))return json({error:"تعداد تلاش‌های بازیابی بیش از حد مجاز است. بعداً دوباره تلاش کن."},429);
    const d=await readBody(request),token=clean(d?.token,100),password=typeof d?.password==="string"?d.password:"";
    if(password.length<12||password.length>128)return json({error:"گذرواژه باید بین ۱۲ تا ۱۲۸ نویسه باشد."},400);
    const tokenHash=await hash(token),now=new Date().toISOString();
    const valid=await env.DB.prepare("SELECT 1 AS yes FROM email_tokens WHERE token_hash=? AND purpose='reset_password' AND expires_at>?").bind(tokenHash,now).first();
    if(!valid)return json({error:"پیوند بازیابی منقضی یا نامعتبر است."},400);
    const nextHash=await passwordHash(password);
    const results=await env.DB.batch([
     env.DB.prepare("UPDATE users SET password_hash=? WHERE id=(SELECT user_id FROM email_tokens WHERE token_hash=? AND purpose='reset_password' AND expires_at>?)").bind(nextHash,tokenHash,now),
     env.DB.prepare("DELETE FROM sessions WHERE user_id=(SELECT user_id FROM email_tokens WHERE token_hash=? AND purpose='reset_password' AND expires_at>?)").bind(tokenHash,now),
     env.DB.prepare("DELETE FROM email_tokens WHERE token_hash=? AND purpose='reset_password' AND expires_at>?").bind(tokenHash,now)
    ]);
    if(!(results?.[0]?.meta?.changes>0))return json({error:"پیوند بازیابی منقضی یا نامعتبر است."},400);
    return json({ok:true,message:"گذرواژه تغییر کرد. اکنون وارد حساب شو."});
   }

   if(path==="/api/auth/logout"&&method==="POST"){
    const token=cookie(request,cookieName);if(token)await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await hash(token)).run();
    return json({ok:true},200,{"set-cookie":clearCookie()});
   }
   const user=await currentUser(request,env);
   if(path==="/api/me"&&method==="GET")return json({user:user?publicUser(user):null});
   if(path==="/api/profile"&&method==="PUT"){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    const d=await readBody(request),display=clean(d?.display_name,60),bio=clean(d?.bio,500);
    if(!display)return json({error:"نام نمایشی الزامی است."},400);
    await env.DB.prepare("UPDATE users SET display_name=?,bio=? WHERE id=?").bind(display,bio,user.id).run();
    return json({ok:true,user:{...publicUser(user),display_name:display,bio}});
   }
   if(path==="/api/account/password"&&method==="POST"){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    const d=await readBody(request),oldPassword=typeof d?.current_password==="string"?d.current_password:"",newPassword=typeof d?.new_password==="string"?d.new_password:"";
    if(newPassword.length<12||newPassword.length>128)return json({error:"گذرواژه جدید باید بین ۱۲ تا ۱۲۸ نویسه باشد."},400);
    const row=await env.DB.prepare("SELECT password_hash FROM users WHERE id=?").bind(user.id).first();
    if(!row||!(await verifyPassword(oldPassword,row.password_hash)))return json({error:"گذرواژه فعلی درست نیست."},401);
    const nextHash=await passwordHash(newPassword),token=b64(crypto.getRandomValues(new Uint8Array(32))),tokenHash=await hash(token),expires=new Date(Date.now()+1000*60*60*24*14).toISOString();
    await env.DB.batch([
     env.DB.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(nextHash,user.id),
     env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(user.id),
     env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(tokenHash,user.id,expires)
    ]);
    return json({ok:true,message:"گذرواژه تغییر کرد و نشست‌های قبلی بسته شدند."},200,{"set-cookie":sessionCookie(token,1209600)});
   }
   if(path==="/api/auth/logout-all"&&method==="POST"){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    await env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(user.id).run();
    return json({ok:true},200,{"set-cookie":clearCookie()});
   }
   if(path==="/api/account/delete"&&method==="POST"){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    const d=await readBody(request),password=typeof d?.password==="string"?d.password:"";
    const row=await env.DB.prepare("SELECT password_hash,role FROM users WHERE id=?").bind(user.id).first();
    if(!row||!(await verifyPassword(password,row.password_hash)))return json({error:"برای حذف حساب، گذرواژه فعلی را درست وارد کن."},401);
    if(row.role==="admin"){
     const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();
     if((count?.n||0)<=1)return json({error:"آخرین مدیر سایت نمی‌تواند حسابش را حذف کند. ابتدا مدیر دیگری تعیین کن."},409);
    }
    await env.DB.prepare("DELETE FROM users WHERE id=?").bind(user.id).run();
    return json({ok:true},200,{"set-cookie":clearCookie()});
   }
   if(path==="/api/admin/settings"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const r=await env.DB.prepare("SELECT key,value FROM app_settings").all(),settings={};
    for(const row of r.results||[])settings[row.key]=row.value;
    return json({settings});
   }
   if(path==="/api/admin/settings"&&method==="PUT"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const d=await readBody(request);if(!d)return json({error:"داده ارسالی معتبر نیست."},400);
    const allowed={site_title_fa:80,site_title_en:80,site_description_fa:300,site_description_en:300,site_announcement_fa:500,site_announcement_en:500};
    const writes=[];
    for(const [key,max] of Object.entries(allowed)){const value=clean(d[key],max);if((key==="site_title_fa"||key==="site_title_en")&&!value)return json({error:"عنوان فارسی و انگلیسی سایت الزامی است."},400);writes.push(env.DB.prepare("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(key,value));}
    for(const key of ["public_registration_enabled","comments_require_approval"]){writes.push(env.DB.prepare("INSERT INTO app_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(key,d[key]===false?"false":"true"));}
    await env.DB.batch(writes);await auditAdmin(env,user,"settings.update","site","settings",{fields:Object.keys(d)});return json({ok:true});
   }
   if(path==="/api/admin/audit"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const r=await env.DB.prepare("SELECT a.id,a.action,a.entity_type,a.entity_id,a.details,a.created_at,u.username,u.display_name FROM admin_audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 100").all();
    return json({events:r.results||[]});
   }
   if(path==="/api/admin/backup"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const specs={
     users:"SELECT id,username,display_name,email,bio,role,created_at,email_verified FROM users LIMIT 5001",
     posts:"SELECT id,author_id,title,slug,excerpt,body,language,status,created_at,updated_at,published_at,cover_url,featured,scheduled_at,reading_minutes FROM posts LIMIT 5001",
     categories:"SELECT id,name_fa,name_en,slug FROM categories LIMIT 5001",
     post_categories:"SELECT post_id,category_id FROM post_categories LIMIT 5001",
     comments:"SELECT id,post_id,user_id,body,status,created_at,parent_id FROM comments LIMIT 5001",
     likes:"SELECT user_id,post_id,created_at FROM likes LIMIT 5001",
     follows:"SELECT follower_id,author_id,created_at FROM follows LIMIT 5001",
     bookmarks:"SELECT user_id,post_id,created_at FROM bookmarks LIMIT 5001",
     app_settings:"SELECT key,value FROM app_settings LIMIT 5001",
     tags:"SELECT id,name,slug FROM tags LIMIT 5001",
     post_tags:"SELECT post_id,tag_id FROM post_tags LIMIT 5001",
     notifications:"SELECT id,user_id,type,title,body,target_url,is_read,created_at FROM notifications LIMIT 5001",
     moderation_reports:"SELECT id,reporter_id,post_id,comment_id,reason,details,status,created_at FROM moderation_reports LIMIT 5001",
     legacy_reports:"SELECT id,post_id,reporter_email,reason,status,created_at FROM reports LIMIT 5001",
     post_revisions:"SELECT id,post_id,created_by,title,excerpt,body,language,status,cover_url,created_at FROM post_revisions LIMIT 5001",
     admin_audit_logs:"SELECT id,actor_id,action,entity_type,entity_id,details,created_at FROM admin_audit_logs LIMIT 5001",
     staff_roles:"SELECT user_id,role_key,assigned_by,assigned_at FROM staff_roles LIMIT 5001",
     post_view_totals:"SELECT post_id,COUNT(*) AS views FROM post_views GROUP BY post_id LIMIT 5001"
    };
    const tables={};
    const results=await Promise.all(Object.entries(specs).map(async([name,sql])=>[name,await env.DB.prepare(sql).all()]));
    for(const [name,result] of results){const rows=result.results||[];if(rows.length>5000)return json({error:"حجم داده برای خروجی یک‌مرحله‌ای بیش از حد مجاز است. از خروجی‌گیری D1 در Cloudflare استفاده کن."},413);tables[name]=rows;}
    const exportedAt=new Date().toISOString();
    await auditAdmin(env,user,"backup.export","site","content-backup",{tables:Object.keys(tables).length});
    const audit=await env.DB.prepare("SELECT id,actor_id,action,entity_type,entity_id,details,created_at FROM admin_audit_logs ORDER BY created_at DESC LIMIT 5001").all();
    if((audit.results||[]).length>5000)return json({error:"گزارش فعالیت بیش از ظرفیت خروجی است. از خروجی‌گیری D1 در Cloudflare استفاده کن."},413);
    tables.admin_audit_logs=audit.results||[];
    const payload=JSON.stringify({format:"technology-blog-backup",format_version:1,schema_version:8,exported_at:exportedAt,exported_by:{id:user.id,username:user.username},security_notice:"This export contains account email addresses and user-generated content. It excludes password hashes, sessions, email tokens, rate-limit buckets and individual anonymous view keys. This is a content/data export, not a complete point-in-time D1 snapshot or a one-click restore package.",tables});
    if(new TextEncoder().encode(payload).byteLength>8*1024*1024)return json({error:"حجم نسخه پشتیبان از سقف ۸ مگابایت بیشتر است. از خروجی‌گیری D1 در Cloudflare استفاده کن."},413);
    const filename="technology-blog-backup-"+exportedAt.slice(0,10)+".json";
    return new Response(payload,{status:200,headers:{"content-type":"application/json; charset=utf-8","content-disposition":'attachment; filename="'+filename+'"',"cache-control":"no-store",...securityHeaders}});
   }
   if(path==="/api/admin/overview"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const [users,posts,published,drafts,pending,comments,views,reports]=await Promise.all([
     env.DB.prepare("SELECT COUNT(*) AS n FROM users").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM posts").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM posts WHERE status='published'").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM posts WHERE status='draft'").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM comments WHERE status='pending'").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM comments").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM post_views").first(),
     env.DB.prepare("SELECT COUNT(*) AS n FROM moderation_reports WHERE status='open'").first()
    ]);
    return json({stats:{users:users?.n||0,posts:posts?.n||0,published:published?.n||0,drafts:drafts?.n||0,pending_comments:pending?.n||0,comments:comments?.n||0,views:views?.n||0,open_reports:reports?.n||0}});
   }
   if(path==="/api/admin/users"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const r=await env.DB.prepare("SELECT id,username,display_name,email,role,created_at,(SELECT role_key FROM staff_roles sr WHERE sr.user_id=users.id) AS staff_role FROM users ORDER BY created_at DESC LIMIT 200").all();
    return json({users:r.results||[]});
   }
   if(path.startsWith("/api/admin/users/")&&path.endsWith("/password-reset")&&method==="POST"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/users/".length,-"/password-reset".length);
    const target=await env.DB.prepare("SELECT id,email FROM users WHERE id=?").bind(id).first();
    if(!target)return json({error:"کاربر پیدا نشد."},404);
    if(!env.RESEND_API_KEY||!env.EMAIL_FROM)return json({error:"سرویس ارسال ایمیل برای بازنشانی گذرواژه پیکربندی نشده است."},503);
    if(!await rateAllowed(env,"admin-reset:"+user.id+":"+id,3,3600))return json({error:"تعداد درخواست‌های بازنشانی برای این کاربر بیش از حد مجاز است."},429);
    const token=await issueEmailToken(env,target,"reset_password"),link=url.origin+"/#reset="+encodeURIComponent(token);
    const sent=await sendMail(env,target.email,"پیوند بازنشانی گذرواژه فناوری بلاگ",'<p>مدیر سایت درخواست ارسال پیوند امن بازنشانی گذرواژه را ثبت کرده است.</p><p><a href="'+link+'">تعیین گذرواژه جدید</a></p><p>این پیوند تا یک ساعت اعتبار دارد و فقط یک بار قابل استفاده است. اگر این درخواست را انتظار نداشتی، آن را نادیده بگیر.</p>');
    if(!sent){await env.DB.prepare("DELETE FROM email_tokens WHERE user_id=? AND purpose='reset_password'").bind(id).run();return json({error:"ارسال ایمیل بازنشانی انجام نشد."},502);}
    await auditAdmin(env,user,"user.password_reset.request","user",id);
    return json({ok:true});
   }
   if(path.startsWith("/api/admin/users/")&&method==="DELETE"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/users/".length);
    if(id===user.id)return json({error:"مدیر نمی‌تواند حساب فعال خودش را از این بخش حذف کند."},409);
    const target=await env.DB.prepare("SELECT id,role FROM users WHERE id=?").bind(id).first();
    if(!target)return json({error:"کاربر پیدا نشد."},404);
    if(target.role==="admin"){
     const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();
     if((count?.n||0)<=1)return json({error:"آخرین مدیر سایت قابل حذف نیست."},409);
    }
    await env.DB.prepare("DELETE FROM users WHERE id=?").bind(id).run();
    await auditAdmin(env,user,"user.delete","user",id,{role:target.role});
    return json({ok:true});
   }
   if(path.startsWith("/api/admin/users/")&&method==="PATCH"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/users/".length),d=await readBody(request);
    if(!d)return json({error:"داده ارسالی معتبر نیست."},400);
    const target=await env.DB.prepare("SELECT id,role,username,email FROM users WHERE id=?").bind(id).first();
    if(!target)return json({error:"کاربر پیدا نشد."},404);
    const writes=[];
    if(Object.hasOwn(d,"display_name")||Object.hasOwn(d,"username")||Object.hasOwn(d,"email")){
     const display=clean(d.display_name,60),username=clean(d.username,30).toLowerCase(),email=clean(d.email,190).toLowerCase();
     if(!display||!/^[a-z0-9_]{3,30}$/.test(username)||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json({error:"نام نمایشی، نام کاربری معتبر و ایمیل معتبر لازم است."},400);
     const duplicate=await env.DB.prepare("SELECT id FROM users WHERE (username=? OR email=?) AND id<>?").bind(username,email,id).first();
     if(duplicate)return json({error:"نام کاربری یا ایمیل واردشده قبلاً استفاده شده است."},409);
     const emailChanged=email!==target.email;
     writes.push(env.DB.prepare("UPDATE users SET display_name=?,username=?,email=?,email_verified=CASE WHEN ?=1 THEN 0 ELSE email_verified END WHERE id=?").bind(display,username,email,emailChanged?1:0,id));
     if(emailChanged)writes.push(env.DB.prepare("DELETE FROM email_tokens WHERE user_id=?").bind(id));
    }
    if(Object.hasOwn(d,"role")){
     const role=d.role;
     if(!["author","admin"].includes(role))return json({error:"نقش انتخاب‌شده معتبر نیست."},400);
     if(id===user.id&&role!=="admin")return json({error:"نمی‌توانی نقش مدیریتی حساب فعلی را حذف کنی."},409);
     if(role!=="admin"&&target.role==="admin"){
      const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users WHERE role='admin'").first();
      if((count?.n||0)<=1)return json({error:"نمی‌توان آخرین مدیر را تنزل داد."},409);
     }
     writes.push(env.DB.prepare("UPDATE users SET role=? WHERE id=?").bind(role,id));
    }
    if(Object.hasOwn(d,"staff_role")){
      const staffRole=d.staff_role;
      if(!["",null,"editor","moderator"].includes(staffRole))return json({error:"نقش سازمانی معتبر نیست."},400);
      if(target.role==="admin"&&staffRole)return json({error:"برای مدیر اصلی نیازی به نقش سازمانی جداگانه نیست."},409);
      if(staffRole)writes.push(env.DB.prepare("INSERT INTO staff_roles(user_id,role_key,assigned_by) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET role_key=excluded.role_key,assigned_by=excluded.assigned_by,assigned_at=CURRENT_TIMESTAMP").bind(id,staffRole,user.id));
      else writes.push(env.DB.prepare("DELETE FROM staff_roles WHERE user_id=?").bind(id));
     }
     if(!writes.length)return json({error:"هیچ تغییری برای ذخیره ارسال نشده است."},400);
    if(id!==user.id)writes.push(env.DB.prepare("DELETE FROM sessions WHERE user_id=?").bind(id));
    await env.DB.batch(writes);
    await auditAdmin(env,user,Object.hasOwn(d,"staff_role")?"user.staff_role.update":"user.update","user",id,{fields:Object.keys(d),staff_role:Object.hasOwn(d,"staff_role")?d.staff_role:undefined});
    return json({ok:true,email_verification_required:Object.hasOwn(d,"email")&&clean(d.email,190).toLowerCase()!==target.email});
   }
   if(path==="/api/admin/posts"&&method==="GET"){
    if(!hasStaffPermission(user,"posts.manage"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const r=await env.DB.prepare("SELECT p.id,p.title,p.slug,p.status,p.created_at,p.updated_at,u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id ORDER BY p.updated_at DESC LIMIT 200").all();
    return json({posts:r.results||[]});
   }
   if(path.startsWith("/api/admin/posts/")&&method==="GET"){
    if(!hasStaffPermission(user,"posts.manage"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const id=path.slice("/api/admin/posts/".length),p=await env.DB.prepare("SELECT * FROM posts WHERE id=?").bind(id).first();
    if(!p)return json({error:"نوشته پیدا نشد."},404);
    const category=await env.DB.prepare("SELECT category_id FROM post_categories WHERE post_id=? LIMIT 1").bind(id).first();
    const tags=await env.DB.prepare("SELECT t.name FROM post_tags pt JOIN tags t ON t.id=pt.tag_id WHERE pt.post_id=? ORDER BY t.name").bind(id).all();
    return json({post:{...p,category_id:category?.category_id||"",tags:(tags.results||[]).map(x=>x.name)}});
   }
   if(path.startsWith("/api/admin/posts/")&&method==="DELETE"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/posts/".length);await env.DB.prepare("DELETE FROM posts WHERE id=?").bind(id).run();await auditAdmin(env,user,"post.delete","post",id);return json({ok:true});
   }
   if(path.startsWith("/api/admin/posts/")&&method==="PATCH"){
    if(!hasStaffPermission(user,"posts.manage"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const id=path.slice("/api/admin/posts/".length),d=await readBody(request);
    if(!["draft","published","hidden"].includes(d?.status))return json({error:"وضعیت نوشته معتبر نیست."},400);
    await env.DB.prepare("UPDATE posts SET status=?,published_at=CASE WHEN ?='published' THEN COALESCE(published_at,?) ELSE published_at END,updated_at=? WHERE id=?").bind(d.status,d.status,new Date().toISOString(),new Date().toISOString(),id).run();
    await auditAdmin(env,user,"post.status","post",id,{status:d.status});
    return json({ok:true});
   }
   if(path==="/api/admin/comments"&&method==="GET"){
    if(!hasStaffPermission(user,"comments.moderate"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const r=await env.DB.prepare("SELECT c.id,c.body,c.status,c.created_at,u.username,u.display_name,p.title AS post_title FROM comments c JOIN users u ON u.id=c.user_id JOIN posts p ON p.id=c.post_id ORDER BY c.created_at DESC LIMIT 200").all();
    return json({comments:r.results||[]});
   }
   if(path.startsWith("/api/admin/comments/")&&method==="DELETE"){
    if(!hasStaffPermission(user,"comments.moderate"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const id=path.slice("/api/admin/comments/".length);await env.DB.prepare("DELETE FROM comments WHERE id=?").bind(id).run();await auditAdmin(env,user,"comment.delete","comment",id);return json({ok:true});
   }
   if(path.startsWith("/api/admin/comments/")&&method==="PATCH"){
    if(!hasStaffPermission(user,"comments.moderate"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const id=path.slice("/api/admin/comments/".length),d=await readBody(request);
    if(!["pending","approved","hidden"].includes(d?.status))return json({error:"وضعیت دیدگاه معتبر نیست."},400);
    await env.DB.prepare("UPDATE comments SET status=? WHERE id=?").bind(d.status,id).run();
    await auditAdmin(env,user,"comment.status","comment",id,{status:d.status});
    return json({ok:true});
   }

   if(path==="/api/bookmarks"&&method==="GET"){
    if(!user)return json({error:"ابتدا وارد حساب شو."},401);
    const r=await env.DB.prepare("SELECT p.id,p.title,p.slug,p.excerpt,p.cover_url,p.published_at,u.username,u.display_name FROM bookmarks b JOIN posts p ON p.id=b.post_id JOIN users u ON u.id=p.author_id WHERE b.user_id=? AND p.status='published' ORDER BY b.created_at DESC LIMIT 200").bind(user.id).all();
    return json({posts:r.results||[]});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/revisions")&&method==="GET"){
    if(!user)return json({error:"برای مشاهده تاریخچه وارد حساب شو."},401);
    const id=decodeURIComponent(path.slice(11,-10));
    const post=await env.DB.prepare("SELECT id,author_id FROM posts WHERE id=?").bind(id).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(post.author_id!==user.id&&user.role!=="admin")return json({error:"اجازه مشاهده تاریخچه این نوشته را نداری."},403);
    const r=await env.DB.prepare("SELECT id,title,excerpt,language,status,cover_url,created_at,created_by FROM post_revisions WHERE post_id=? ORDER BY created_at DESC LIMIT 30").bind(id).all();
    return json({revisions:r.results||[]});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/restore")&&method==="POST"){
    if(!user)return json({error:"برای بازیابی نسخه وارد حساب شو."},401);
    const parts=path.split("/");
    if(parts.length!==7||parts[1]!=="api"||parts[2]!=="posts"||parts[4]!=="revisions"||parts[6]!=="restore")return json({error:"نشانی بازیابی معتبر نیست."},400);
    const postId=decodeURIComponent(parts[3]),revisionId=decodeURIComponent(parts[5]);
    const post=await env.DB.prepare("SELECT * FROM posts WHERE id=?").bind(postId).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(post.author_id!==user.id&&user.role!=="admin")return json({error:"اجازه بازیابی این نوشته را نداری."},403);
    const revision=await env.DB.prepare("SELECT * FROM post_revisions WHERE id=? AND post_id=?").bind(revisionId,postId).first();
    if(!revision)return json({error:"نسخه موردنظر پیدا نشد."},404);
    await env.DB.batch([
     env.DB.prepare("INSERT INTO post_revisions(id,post_id,created_by,title,excerpt,body,language,status,cover_url) VALUES(?,?,?,?,?,?,?,?,?)").bind(uid(),postId,user.id,post.title,post.excerpt,post.body,post.language,post.status,post.cover_url||""),
     env.DB.prepare("UPDATE posts SET title=?,excerpt=?,body=?,language=?,status=?,cover_url=?,scheduled_at=NULL,updated_at=? WHERE id=?").bind(revision.title,revision.excerpt,revision.body,revision.language,revision.status,revision.cover_url||"",new Date().toISOString(),postId)
    ]);
    return json({ok:true,message:"نسخه انتخاب‌شده بازیابی شد."});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/bookmark")&&method==="POST"){
    if(!user)return json({error:"برای ذخیره نوشته وارد حساب شو."},401);
    const slug=decodeURIComponent(path.slice(11,-9)),post=await env.DB.prepare("SELECT id,author_id FROM posts WHERE slug=? AND status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    const old=await env.DB.prepare("SELECT 1 AS yes FROM bookmarks WHERE user_id=? AND post_id=?").bind(user.id,post.id).first();
    if(old)await env.DB.prepare("DELETE FROM bookmarks WHERE user_id=? AND post_id=?").bind(user.id,post.id).run();
    else await env.DB.prepare("INSERT INTO bookmarks(user_id,post_id) VALUES(?,?)").bind(user.id,post.id).run();
    return json({saved:!old});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/report")&&method==="POST"){
    const slug=decodeURIComponent(path.slice(11,-7)),post=await env.DB.prepare("SELECT id FROM posts WHERE slug=? AND status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(!await rateAllowed(env,"report:"+await hash(request.headers.get("CF-Connecting-IP")||"unknown"),5,3600))return json({error:"تعداد گزارش‌های ارسالی بیش از حد مجاز است. بعداً تلاش کن."},429);
    const d=await readBody(request),reason=clean(d?.reason,80),details=clean(d?.details,1000);
    if(reason.length<3)return json({error:"دلیل گزارش را مشخص کن."},400);
    await env.DB.prepare("INSERT INTO moderation_reports(id,reporter_id,post_id,reason,details) VALUES(?,?,?,?,?)").bind(uid(),user?.id||null,post.id,reason,details).run();
    return json({ok:true,message:"گزارش برای بررسی ثبت شد."},201);
   }
   if(path==="/api/notifications"&&method==="GET"){
    if(!user)return json({error:"ابتدا وارد حساب شو."},401);
    const r=await env.DB.prepare("SELECT id,type,title,body,target_url,is_read,created_at FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(user.id).all();
    return json({notifications:r.results||[]});
   }
   if(path==="/api/notifications/read-all"&&method==="POST"){
    if(!user)return json({error:"ابتدا وارد حساب شو."},401);
    await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE user_id=?").bind(user.id).run();
    return json({ok:true});
   }
   if(path.startsWith("/api/notifications/")&&method==="PATCH"){
    if(!user)return json({error:"ابتدا وارد حساب شو."},401);
    await env.DB.prepare("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?").bind(path.slice(18),user.id).run();
    return json({ok:true});
   }
   if(path==="/api/admin/reports"&&method==="GET"){
    if(!hasStaffPermission(user,"reports.moderate"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const r=await env.DB.prepare("SELECT r.id,r.reason,r.details,r.status,r.created_at,p.title AS post_title,c.body AS comment_body,u.username FROM moderation_reports r LEFT JOIN posts p ON p.id=r.post_id LEFT JOIN comments c ON c.id=r.comment_id LEFT JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 200").all();
    return json({reports:r.results||[]});
   }
   if(path.startsWith("/api/admin/reports/")&&method==="PATCH"){
    if(!hasStaffPermission(user,"reports.moderate"))return json({error:"دسترسی لازم برای این بخش را نداری."},403);
    const d=await readBody(request);
    if(!["open","reviewing","resolved","rejected"].includes(d?.status))return json({error:"وضعیت گزارش معتبر نیست."},400);
    await env.DB.prepare("UPDATE moderation_reports SET status=? WHERE id=?").bind(d.status,path.slice(19)).run();
    return json({ok:true});
   }
   if(path.startsWith("/api/authors/")&&method==="GET"){
    const username=clean(path.slice(13),30).toLowerCase();
    const author=await env.DB.prepare("SELECT username,display_name,bio,created_at FROM users WHERE username=?").bind(username).first();
    if(!author)return json({error:"نویسنده پیدا نشد."},404);
    const posts=await env.DB.prepare("SELECT id,title,slug,excerpt,cover_url,published_at FROM posts WHERE author_id=(SELECT id FROM users WHERE username=?) AND status='published' ORDER BY published_at DESC LIMIT 100").bind(username).all();
    return json({author,posts:posts.results||[]});
   }

   if(path==="/api/categories"&&method==="GET"){
    const r=await env.DB.prepare("SELECT id,name_fa,name_en,slug FROM categories ORDER BY name_fa").all();
    return json({categories:r.results||[]});
   }
   if(path==="/api/admin/categories"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const r=await env.DB.prepare("SELECT id,name_fa,name_en,slug FROM categories ORDER BY name_fa").all();
    return json({categories:r.results||[]});
   }
   if(path==="/api/admin/categories"&&method==="POST"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const d=await readBody(request),fa=clean(d?.name_fa,60),en=clean(d?.name_en,60);
    if(!fa||!en)return json({error:"نام فارسی و انگلیسی دسته‌بندی لازم است."},400);
    const id=uid(),slug=slugify(fa)+"-"+id.slice(0,6);
    await env.DB.prepare("INSERT INTO categories(id,name_fa,name_en,slug) VALUES(?,?,?,?)").bind(id,fa,en,slug).run();
    await auditAdmin(env,user,"category.create","category",id,{name_fa:fa,name_en:en});
    return json({ok:true,id},201);
   }
   if(path.startsWith("/api/admin/categories/")&&method==="PATCH"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/categories/".length),d=await readBody(request),fa=clean(d?.name_fa,60),en=clean(d?.name_en,60);
    if(!fa||!en)return json({error:"نام فارسی و انگلیسی دسته‌بندی لازم است."},400);
    await env.DB.prepare("UPDATE categories SET name_fa=?,name_en=? WHERE id=?").bind(fa,en,id).run();await auditAdmin(env,user,"category.update","category",id,{name_fa:fa,name_en:en});return json({ok:true});
   }
   if(path.startsWith("/api/admin/categories/")&&method==="DELETE"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const id=path.slice("/api/admin/categories/".length);await env.DB.prepare("DELETE FROM categories WHERE id=?").bind(id).run();await auditAdmin(env,user,"category.delete","category",id); 
    return json({ok:true});
   }
   if(path==="/api/search/suggestions"&&method==="GET"){
    const q=normalizeSearch(clean(url.searchParams.get("q"),80));
    if(q.length<2)return json({suggestions:[]});
    const terms=[...new Set(q.split(" ").filter(Boolean))].slice(0,4);
    const title=searchColumn("p.title"),excerpt=searchColumn("p.excerpt");
    const where=["p.status='published'",...terms.map(()=>"("+title+" LIKE ? OR "+excerpt+" LIKE ?)")];
    const bindings=[];for(const term of terms)bindings.push("%"+term+"%","%"+term+"%");
    const result=await env.DB.prepare("SELECT p.title,p.slug FROM posts p WHERE "+where.join(" AND ")+" ORDER BY CASE WHEN "+title+" LIKE ? THEN 0 ELSE 1 END,p.published_at DESC LIMIT 6").bind(...bindings,q+"%").all();
    return json({suggestions:(result.results||[]).map(row=>({title:row.title,slug:row.slug}))});
   }
   if(path==="/api/posts"&&method==="GET"){
    const rawQuery=clean(url.searchParams.get("q"),100);
    const q=normalizeSearch(rawQuery);
    const category=clean(url.searchParams.get("category"),100);
    const limit=Math.min(Math.max(Number(url.searchParams.get("limit"))||12,1),50);
    const offset=Math.min(Math.max(Number(url.searchParams.get("offset"))||0,0),10000);
    const where=["p.status='published'"],bindings=[];
    const titleSearch=searchColumn("p.title"),excerptSearch=searchColumn("p.excerpt"),bodySearch=searchColumn("p.body");
    if(q){
     const terms=[...new Set(q.split(" ").filter(Boolean))].slice(0,8);
     for(const term of terms){
      const pattern="%"+term+"%";
      where.push("("+[
       titleSearch+" LIKE ?",excerptSearch+" LIKE ?",bodySearch+" LIKE ?",
       "EXISTS (SELECT 1 FROM post_tags pt JOIN tags t ON t.id=pt.tag_id WHERE pt.post_id=p.id AND "+searchColumn("t.name")+" LIKE ?)",
       "EXISTS (SELECT 1 FROM post_categories pc JOIN categories c ON c.id=pc.category_id WHERE pc.post_id=p.id AND ("+searchColumn("c.name_fa")+" LIKE ? OR "+searchColumn("c.name_en")+" LIKE ?))"
      ].join(" OR ")+")");
      bindings.push(pattern,pattern,pattern,pattern,pattern,pattern);
     }
    }
    if(category){where.push("EXISTS (SELECT 1 FROM post_categories pc WHERE pc.post_id=p.id AND pc.category_id=?)");bindings.push(category);}
    const sql="SELECT p.id,p.title,p.slug,p.excerpt,p.language,p.published_at,p.cover_url, "+
      "(SELECT c.name_fa FROM categories c JOIN post_categories pc ON pc.category_id=c.id WHERE pc.post_id=p.id LIMIT 1) AS category_name_fa, "+
      "(SELECT c.name_en FROM categories c JOIN post_categories pc ON pc.category_id=c.id WHERE pc.post_id=p.id LIMIT 1) AS category_name_en, "+
      "u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE "+where.join(" AND ")+
      " ORDER BY "+(q?"CASE WHEN "+titleSearch+" LIKE ? THEN 0 WHEN "+titleSearch+" LIKE ? THEN 1 ELSE 2 END, ":"")+"p.published_at DESC LIMIT ? OFFSET ?";
    if(q)bindings.push(q+"%","%"+q+"%");
    const result=await env.DB.prepare(sql).bind(...bindings,limit+1,offset).all();
    const rows=result.results||[];
    return json({posts:rows.slice(0,limit),has_more:rows.length>limit});
   }

   if(path.startsWith("/api/posts/")&&path.endsWith("/bookmark-state")&&method==="GET"){
    if(!user)return json({saved:false});
    const slug=decodeURIComponent(path.slice(11,-15));
    const row=await env.DB.prepare("SELECT 1 AS yes FROM bookmarks b JOIN posts p ON p.id=b.post_id WHERE b.user_id=? AND p.slug=?").bind(user.id,slug).first();
    return json({saved:!!row});
   }

   if(path.startsWith("/api/posts/")&&method==="GET"){
    const slug=decodeURIComponent(path.slice(11));
    const post=await env.DB.prepare("SELECT p.id,p.title,p.slug,p.excerpt,p.body,p.language,p.published_at,p.cover_url,p.author_id,u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.slug=? AND p.status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    const comments=await env.DB.prepare("SELECT c.id,c.body,c.parent_id,c.created_at,u.username,u.display_name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? AND c.status='approved' ORDER BY c.created_at ASC LIMIT 100").bind(post.id).all();
    const likes=await env.DB.prepare("SELECT COUNT(*) AS count FROM likes WHERE post_id=?").bind(post.id).first();
    const views=await env.DB.prepare("SELECT COUNT(*) AS count FROM post_views WHERE post_id=?").bind(post.id).first();
    const viewer=await hash((request.headers.get("CF-Connecting-IP")||"anonymous")+"|"+(request.headers.get("User-Agent")||"")+"|"+post.id);
    await env.DB.prepare("INSERT OR IGNORE INTO post_views(post_id,viewer_key) VALUES(?,?)").bind(post.id,viewer).run();
    return json({post,comments:comments.results||[],likes:likes?.count||0,views:views?.count||0});
   }
   if(path==="/api/posts"&&method==="POST"){
    if(!user)return json({error:"برای نوشتن وارد حساب شو."},401);
    const d=await readBody(request),title=clean(d?.title,160),body=clean(d?.body,30000),excerpt=clean(d?.excerpt,300);
    if(title.length<3||body.length<20)return json({error:"عنوان حداقل ۳ و متن نوشته حداقل ۲۰ نویسه باشد."},400);
    const scheduledAt=typeof d.scheduled_at==="string"&&Number.isFinite(Date.parse(d.scheduled_at))&&Date.parse(d.scheduled_at)>Date.now()?new Date(d.scheduled_at).toISOString():null;
    const status=d.status==="published"&&!scheduledAt?"published":"draft",id=uid();
    let slug=slugify(title)+"-"+id.slice(0,8);
    const readingMinutes=Math.max(1,Math.ceil(body.trim().split(" ").length/220));
    await env.DB.prepare("INSERT INTO posts(id,author_id,title,slug,excerpt,body,language,status,published_at,cover_url,scheduled_at,reading_minutes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,user.id,title,slug,excerpt,body,d.language==="en"?"en":"fa",status,status==="published"?new Date().toISOString():null,clean(d.cover_url,500),scheduledAt,readingMinutes).run();
    if(d.category_id||Array.isArray(d.tags))await saveTaxonomy(id,d.category_id,d.tags,env);
    return json({ok:true,post:{id,title,slug,status}},201);
   }
   if(path.startsWith("/api/posts/")&&["PUT","DELETE"].includes(method)){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    const id=path.slice(11);
    const post=await env.DB.prepare("SELECT * FROM posts WHERE id=?").bind(id).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(post.author_id!==user.id&&user.role!=="admin")return json({error:"اجازه انجام این کار را نداری."},403);
    if(method==="DELETE"){await env.DB.prepare("DELETE FROM posts WHERE id=?").bind(id).run();return json({ok:true});}
    const d=await readBody(request);
    if(!d)return json({error:"داده ارسالی معتبر نیست."},400);
    const title=clean(d.title,160),body=clean(d.body,30000),excerpt=clean(d.excerpt,300),status=d.status==="published"?"published":"draft";
    if(title.length<3||body.length<20)return json({error:"عنوان یا متن نوشته کوتاه است."},400);
    const scheduledAt=typeof d.scheduled_at==="string"&&Number.isFinite(Date.parse(d.scheduled_at))&&Date.parse(d.scheduled_at)>Date.now()?new Date(d.scheduled_at).toISOString():null;
    const nextStatus=status==="published"&&!scheduledAt?"published":"draft";
    const nextLanguage=d.language==="en"?"en":"fa",nextCover=clean(d.cover_url,500);
    if(post.title!==title||post.excerpt!==excerpt||post.body!==body||post.language!==nextLanguage||post.status!==nextStatus||(post.cover_url||"")!==nextCover){
     await env.DB.prepare("INSERT INTO post_revisions(id,post_id,created_by,title,excerpt,body,language,status,cover_url) VALUES(?,?,?,?,?,?,?,?,?)").bind(uid(),id,user.id,post.title,post.excerpt,post.body,post.language,post.status,post.cover_url||"").run();
    }
    await env.DB.prepare("UPDATE posts SET title=?,excerpt=?,body=?,language=?,status=?,updated_at=?,published_at=?,cover_url=?,scheduled_at=?,reading_minutes=? WHERE id=?").bind(title,excerpt,body,nextLanguage,nextStatus,new Date().toISOString(),nextStatus==="published"?(post.published_at||new Date().toISOString()):null,nextCover,scheduledAt,Math.max(1,Math.ceil(body.trim().split(" ").length/220)),id).run();
    if(d.category_id!==undefined||Array.isArray(d.tags))await saveTaxonomy(id,d.category_id,d.tags,env);
    return json({ok:true});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/comments")&&method==="POST"){
    if(!user)return json({error:"برای ثبت دیدگاه وارد حساب شو."},401);
    const slug=decodeURIComponent(path.slice(11,-9)),post=await env.DB.prepare("SELECT id,author_id FROM posts WHERE slug=? AND status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(!await rateAllowed(env,"comment:"+await hash(user.id),8,600))return json({error:"تعداد دیدگاه‌های ارسالی بیش از حد مجاز است. بعداً تلاش کن."},429);
    const d=await readBody(request),body=clean(d?.body,2000);if(body.length<2)return json({error:"متن دیدگاه کوتاه است."},400);
    const parentId=typeof d?.parent_id==="string"?d.parent_id:null;
    if(parentId){const parent=await env.DB.prepare("SELECT id FROM comments WHERE id=? AND post_id=? AND status='approved'").bind(parentId,post.id).first();if(!parent)return json({error:"دیدگاه مرجع معتبر نیست."},400);}
    const commentId=uid(),reviewSetting=await env.DB.prepare("SELECT value FROM app_settings WHERE key='comments_require_approval'").first(),commentStatus=reviewSetting?.value==="false"?"approved":"pending";await env.DB.prepare("INSERT INTO comments(id,post_id,user_id,body,parent_id,status) VALUES(?,?,?,?,?,?)").bind(commentId,post.id,user.id,body,parentId,commentStatus).run();
    if(post.author_id!==user.id)await env.DB.prepare("INSERT INTO notifications(id,user_id,type,title,body,target_url) VALUES(?,?,?,?,?,?)").bind(uid(),post.author_id,"comment","دیدگاه تازه","برای یکی از نوشته‌هایت دیدگاه تازه‌ای ثبت شده است.","#post="+encodeURIComponent(slug)).run();
    return json({ok:true,message:"دیدگاه پس از بررسی نمایش داده می‌شود."},201);
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/like")&&method==="POST"){
    if(!user)return json({error:"برای پسندیدن وارد حساب شو."},401);
    const slug=decodeURIComponent(path.slice(11,-5)),post=await env.DB.prepare("SELECT id FROM posts WHERE slug=? AND status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    const old=await env.DB.prepare("SELECT user_id FROM likes WHERE user_id=? AND post_id=?").bind(user.id,post.id).first();
    if(old)await env.DB.prepare("DELETE FROM likes WHERE user_id=? AND post_id=?").bind(user.id,post.id).run();
    else await env.DB.prepare("INSERT INTO likes(user_id,post_id) VALUES(?,?)").bind(user.id,post.id).run();
    const count=await env.DB.prepare("SELECT COUNT(*) AS count FROM likes WHERE post_id=?").bind(post.id).first();
    return json({liked:!old,count:count.count});
   }
   if(path==="/api/my/posts"&&method==="GET"){
    if(!user)return json({error:"وارد حساب شو."},401);
    const r=await env.DB.prepare(`SELECT p.id,p.title,p.slug,p.excerpt,p.body,p.language,p.status,p.updated_at,p.cover_url,p.scheduled_at,p.reading_minutes,
 (SELECT pc.category_id FROM post_categories pc WHERE pc.post_id=p.id LIMIT 1) AS category_id,
 (SELECT json_group_array(t.name) FROM post_tags pt JOIN tags t ON t.id=pt.tag_id WHERE pt.post_id=p.id) AS tags_json
 FROM posts p WHERE p.author_id=? ORDER BY p.updated_at DESC LIMIT 100`).bind(user.id).all();
    return json({posts:r.results||[]});
   }

   if(path==="/api/admin/reports"&&method==="GET"){
    if(!adminUser(user))return json({error:"دسترسی مدیر لازم است."},403);
    const r=await env.DB.prepare("SELECT r.id,r.reason,r.details,r.status,r.created_at,p.title AS post_title,c.body AS comment_body,u.username FROM moderation_reports r LEFT JOIN posts p ON p.id=r.post_id LEFT JOIN comments c ON c.id=r.comment_id LEFT JOIN users u ON u.id=r.reporter_id ORDER BY r.created_at DESC LIMIT 200").all();
    return json({reports:r.results||[]});
   }

   return json({error:"Not found"},404);
  }
  if(!env.ASSETS)return new Response("Assets unavailable",{status:503,headers:securityHeaders});
  const asset=await env.ASSETS.fetch(request);
  const headers=new Headers(asset.headers);
  for(const [name,value] of Object.entries(securityHeaders))headers.set(name,value);
  headers.set("strict-transport-security","max-age=31536000");
  if(path==="/"||path.endsWith(".html")){
   headers.set("content-security-policy","default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; img-src 'self' https: data:; style-src 'self'; script-src 'self'; connect-src 'self'; upgrade-insecure-requests");
  }
  return new Response(asset.body,{status:asset.status,statusText:asset.statusText,headers});
 }catch(e){if(e instanceof RangeError&&e.message==="request_body_too_large")return json({error:"حجم درخواست بیش از حد مجاز است."},413);if(e instanceof URIError)return json({error:"نشانی درخواست معتبر نیست."},400);const reference=crypto.randomUUID();console.error("Hamdel Blog request failed", {reference,path,method,stage,message:e?.message,stack:e?.stack});return json({error:"خطای داخلی سرویس. دوباره تلاش کن.",reference},500);}
}};
