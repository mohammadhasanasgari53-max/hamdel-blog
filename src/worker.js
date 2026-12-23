const json=(data,status=200,headers={})=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store",...headers}});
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
const readBody=async req=>{try{return await req.json()}catch{return null}};
const clean=(v,max)=>typeof v==="string"?v.trim().slice(0,max):"";
const cookie=(req,name)=>((req.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="))||"").slice(name.length+1);
const sessionCookie=(token,maxAge)=>cookieName+"="+token+"; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="+maxAge;
const clearCookie=()=>cookieName+"=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0";
const requireOrigin=(req,url)=>req.headers.get("Origin")===url.origin;
async function currentUser(req,env){
 const token=cookie(req,cookieName);if(!token)return null;
 const tokenHash=await hash(token);
 const row=await env.DB.prepare("SELECT u.id,u.username,u.display_name,u.email,u.bio,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?").bind(tokenHash,new Date().toISOString()).first();
 return row||null;
}
const publicUser=u=>({id:u.id,username:u.username,display_name:u.display_name,bio:u.bio||"",role:u.role});
const slugify=s=>s.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g,"").replace(/[^\p{L}\p{N}]+/gu,"-").replace(/^-|-$/g,"").slice(0,70)||"post";
async function createSession(userId,env){
 const token=b64(crypto.getRandomValues(new Uint8Array(32)));
 const expires=new Date(Date.now()+1000*60*60*24*14).toISOString();
 await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await hash(token),userId,expires).run();
 return token;
}
export default {async fetch(request,env){
 const url=new URL(request.url),path=url.pathname,method=request.method;
 let stage="request";
 try{
  if(path==="/api/health"&&method==="GET")return json({ok:true,service:"Technology Blog API",version:"1.2.0"});
  if(path.startsWith("/api/")){
   if(!env.DB)return json({error:"Database is not configured"},503);
   if(["POST","PUT","PATCH","DELETE"].includes(method)&&!requireOrigin(request,url))return json({error:"Invalid request origin"},403);
   if(path==="/api/auth/register"&&method==="POST"){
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
    const d=await readBody(request);if(!d)return json({error:"Invalid JSON"},400);
    const identity=clean(d.identity,190).toLowerCase(),password=typeof d.password==="string"?d.password:"";
    const user=await env.DB.prepare("SELECT * FROM users WHERE username=? OR email=?").bind(identity,identity).first();
    if(!user||!(await verifyPassword(password,user.password_hash)))return json({error:"نام کاربری یا گذرواژه نادرست است."},401);
    const token=await createSession(user.id,env);
    return json({user:publicUser(user)},200,{"set-cookie":sessionCookie(token,1209600)});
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
   if(path==="/api/posts"&&method==="GET"){
    const q=clean(url.searchParams.get("q"),100),limit=Math.min(Math.max(Number(url.searchParams.get("limit"))||20,1),50);
    const result=q
      ?await env.DB.prepare("SELECT p.id,p.title,p.slug,p.excerpt,p.language,p.published_at,u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.status='published' AND (p.title LIKE ? OR p.excerpt LIKE ? OR p.body LIKE ?) ORDER BY p.published_at DESC LIMIT ?").bind("%"+q+"%","%"+q+"%","%"+q+"%",limit).all()
      :await env.DB.prepare("SELECT p.id,p.title,p.slug,p.excerpt,p.language,p.published_at,u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.status='published' ORDER BY p.published_at DESC LIMIT ?").bind(limit).all();
    return json({posts:result.results||[]});
   }
   if(path.startsWith("/api/posts/")&&method==="GET"){
    const slug=decodeURIComponent(path.slice(11));
    const post=await env.DB.prepare("SELECT p.id,p.title,p.slug,p.excerpt,p.body,p.language,p.published_at,p.author_id,u.username,u.display_name FROM posts p JOIN users u ON u.id=p.author_id WHERE p.slug=? AND p.status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    const comments=await env.DB.prepare("SELECT c.id,c.body,c.created_at,u.username,u.display_name FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? AND c.status='approved' ORDER BY c.created_at ASC LIMIT 100").bind(post.id).all();
    const likes=await env.DB.prepare("SELECT COUNT(*) AS count FROM likes WHERE post_id=?").bind(post.id).first();
    return json({post,comments:comments.results||[],likes:likes?.count||0});
   }
   if(path==="/api/posts"&&method==="POST"){
    if(!user)return json({error:"برای نوشتن وارد حساب شو."},401);
    const d=await readBody(request),title=clean(d?.title,160),body=clean(d?.body,30000),excerpt=clean(d?.excerpt,300);
    if(title.length<3||body.length<20)return json({error:"عنوان حداقل ۳ و متن نوشته حداقل ۲۰ نویسه باشد."},400);
    const status=d.status==="published"?"published":"draft",id=uid();
    let slug=slugify(title)+"-"+id.slice(0,8);
    await env.DB.prepare("INSERT INTO posts(id,author_id,title,slug,excerpt,body,language,status,published_at) VALUES(?,?,?,?,?,?,?,?,?)").bind(id,user.id,title,slug,excerpt,body,d.language==="en"?"en":"fa",status,status==="published"?new Date().toISOString():null).run();
    return json({ok:true,post:{id,title,slug,status}},201);
   }
   if(path.startsWith("/api/posts/")&&["PUT","DELETE"].includes(method)){
    if(!user)return json({error:"برای این کار وارد حساب شو."},401);
    const id=path.slice(11);
    const post=await env.DB.prepare("SELECT * FROM posts WHERE id=?").bind(id).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    if(post.author_id!==user.id&&user.role!=="admin")return json({error:"اجازه انجام این کار را نداری."},403);
    if(method==="DELETE"){await env.DB.prepare("DELETE FROM posts WHERE id=?").bind(id).run();return json({ok:true});}
    const d=await readBody(request),title=clean(d?.title,160),body=clean(d?.body,30000),excerpt=clean(d?.excerpt,300),status=d.status==="published"?"published":"draft";
    if(title.length<3||body.length<20)return json({error:"عنوان یا متن نوشته کوتاه است."},400);
    await env.DB.prepare("UPDATE posts SET title=?,excerpt=?,body=?,language=?,status=?,updated_at=?,published_at=? WHERE id=?").bind(title,excerpt,body,d.language==="en"?"en":"fa",status,new Date().toISOString(),status==="published"?(post.published_at||new Date().toISOString()):null,id).run();
    return json({ok:true});
   }
   if(path.startsWith("/api/posts/")&&path.endsWith("/comments")&&method==="POST"){
    if(!user)return json({error:"برای ثبت دیدگاه وارد حساب شو."},401);
    const slug=decodeURIComponent(path.slice(11,-9)),post=await env.DB.prepare("SELECT id FROM posts WHERE slug=? AND status='published'").bind(slug).first();
    if(!post)return json({error:"نوشته پیدا نشد."},404);
    const d=await readBody(request),body=clean(d?.body,2000);if(body.length<2)return json({error:"متن دیدگاه کوتاه است."},400);
    await env.DB.prepare("INSERT INTO comments(id,post_id,user_id,body) VALUES(?,?,?,?)").bind(uid(),post.id,user.id,body).run();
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
    const r=await env.DB.prepare("SELECT id,title,slug,excerpt,body,language,status,updated_at FROM posts WHERE author_id=? ORDER BY updated_at DESC LIMIT 100").bind(user.id).all();
    return json({posts:r.results||[]});
   }
   return json({error:"Not found"},404);
  }
  return env.ASSETS?env.ASSETS.fetch(request):new Response("Assets unavailable",{status:503});
 }catch(e){const reference=crypto.randomUUID();console.error("Hamdel Blog request failed", {reference,path,method,stage,message:e?.message,stack:e?.stack});const diagnostic=path==="/api/auth/register"?" (مرحله تشخیصی: "+stage+")":"";return json({error:"خطای داخلی سرویس. دوباره تلاش کن."+diagnostic,reference},500);}
}};
