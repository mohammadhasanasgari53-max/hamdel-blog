const json=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json; charset=utf-8","cache-control":"no-store"}});
export default {
 async fetch(request,env){
  const url=new URL(request.url);
  if(url.pathname==="/api/health"&&request.method==="GET") return json({ok:true,service:"Hamdel Blog API",version:"1.0.0"});
  if(url.pathname==="/api/posts"&&request.method==="GET"){
   if(!env.DB) return json({error:"Database is not configured"},503);
   const limit=Math.min(Math.max(Number(url.searchParams.get("limit"))||20,1),50);
   const result=await env.DB.prepare("SELECT id,title,slug,excerpt,language,published_at FROM posts WHERE status=? ORDER BY published_at DESC LIMIT ?").bind("published",limit).all();
   return json({posts:result.results||[]});
  }
  if(url.pathname.startsWith("/api/")) return json({error:"Not found"},404);
  return env.ASSETS?env.ASSETS.fetch(request):new Response("Assets unavailable",{status:503});
 }
};