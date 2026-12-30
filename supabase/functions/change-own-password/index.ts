// Supabase Edge Function: change-own-password
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{...cors,"Content-Type":"application/json"}});
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply({error:"Method not allowed"},405);
 const url=Deno.env.get("SUPABASE_URL")!,key=Deno.env.get("SUPABASE_ANON_KEY")!,auth=req.headers.get("Authorization");
 if(!auth)return reply({error:"Authentication required"},401);
 const db=createClient(url,key,{global:{headers:{Authorization:auth}}});
 const {data:{user},error}=await db.auth.getUser();if(error||!user)return reply({error:"Invalid session"},401);
 const body=await req.json().catch(()=>({})),password=String(body.new_password||"");
 if(password.length<12)return reply({error:"Password must be at least 12 characters"},400);
 const {error:up}=await db.auth.updateUser({password,user_metadata:{...user.user_metadata,must_change_password:false}});
 if(up)return reply({error:up.message},400);
 return reply({success:true});
});
