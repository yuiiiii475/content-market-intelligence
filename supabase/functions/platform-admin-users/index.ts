// Supabase Edge Function: platform-admin-users
// Deploy with SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY configured as function secrets.
// Authenticated caller must be a platform super-admin. Never expose the service-role key to browsers.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers:{...cors,"Content-Type":"application/json"}});
Deno.serve(async req=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply({error:"Method not allowed"},405);
 const url=Deno.env.get("SUPABASE_URL")!,anon=Deno.env.get("SUPABASE_ANON_KEY")!,service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
 const auth=req.headers.get("Authorization");if(!auth)return reply({error:"Authentication required"},401);
 const caller=createClient(url,anon,{global:{headers:{Authorization:auth}}});
 const {data:{user},error:ue}=await caller.auth.getUser();if(ue||!user)return reply({error:"Invalid session"},401);
 const {data:isAdmin,error:ae}=await caller.rpc("is_platform_super_admin");if(ae||!isAdmin)return reply({error:"Super administrator required"},403);
 const admin=createClient(url,service);
 const body=await req.json().catch(()=>({}));
 const action=body.action;
 if(action==="create"){
  const email=String(body.email||"").trim().toLowerCase(),name=String(body.display_name||"").trim(),employee=String(body.employee_code||"").trim();
  if(!email||!email.includes("@"))return reply({error:"Valid company email required"},400);
  const temp=crypto.randomUUID().replace(/-/g,"")+"aA1!";
  const {data:created,error}=await admin.auth.admin.createUser({email,password:temp,email_confirm:true,user_metadata:{display_name:name,employee_code:employee,must_change_password:true}});
  if(error)return reply({error:error.message},400);
  const {error:regErr}=await admin.rpc("admin_register_platform_user",{p_email:email,p_display_name:name||null,p_employee_code:employee||null});
  if(regErr){await admin.auth.admin.deleteUser(created.user.id);return reply({error:regErr.message},400);}
  await admin.from("platform_users").update({auth_user_id:created.user.id}).eq("email",email);
  await admin.from("platform_audit_log").insert({actor_user_id:user.id,action:"create_login_account",details:{email}});
  return reply({success:true,email,temporary_password:temp,force_change:true});
 }
 if(action==="reset"){
  const email=String(body.email||"").trim().toLowerCase();
  const {data:row,error:re}=await admin.from("platform_users").select("auth_user_id").eq("email",email).single();
  if(re||!row?.auth_user_id)return reply({error:"Registered login account not found"},404);
  const temp=crypto.randomUUID().replace(/-/g,"")+"aA1!";
  const {error}=await admin.auth.admin.updateUserById(row.auth_user_id,{password:temp,user_metadata:{must_change_password:true}});
  if(error)return reply({error:error.message},400);
  await admin.from("platform_audit_log").insert({actor_user_id:user.id,target_platform_user_id:body.platform_user_id||null,action:"reset_login_password",details:{email}});
  return reply({success:true,email,temporary_password:temp,force_change:true});
 }
 return reply({error:"Unsupported action"},400);
});
