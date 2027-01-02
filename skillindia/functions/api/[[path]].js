// ===== Firebase Storage helpers (replaces env.PHOTOS R2 binding) =====
// Required env vars (set as Cloudflare secrets, not plain vars):
//   FIREBASE_PROJECT_ID        -> e.g. "my-project-id"
//   FIREBASE_STORAGE_BUCKET    -> e.g. "my-project-id.appspot.com"
//   FIREBASE_CLIENT_EMAIL      -> from service account JSON "client_email"
//   FIREBASE_PRIVATE_KEY       -> from service account JSON "private_key"
//                                 (paste with real newlines or \n escaped, both handled below)

let _cachedToken = null; // {token, exp} cached per-isolate

function pemToDer(pem) {
  const b64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/, "")
    .replace(/-----END PRIVATE KEY-----/, "")
    .replace(/\\n/g, "\n")
    .replace(/\n/g, "")
    .trim();
  return unb64(b64);
}

async function importPrivateKey(pem) {
  const der = pemToDer(pem);
  return crypto.subtle.importKey(
    "pkcs8",
    der,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );
}

function b64url(bytesOrStr) {
  let bytes;
  if (typeof bytesOrStr === "string") bytes = enc.encode(bytesOrStr);
  else bytes = new Uint8Array(bytesOrStr);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function getAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);
  if (_cachedToken && _cachedToken.exp - 60 > now) return _cachedToken.token;

  const header = { alg: "RS256", typ: "JWT" };
  const claim = {
    iss: env.FIREBASE_CLIENT_EMAIL,
    scope: "https://www.googleapis.com/auth/devstorage.read_write",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  };
  const unsigned = b64url(JSON.stringify(header)) + "." + b64url(JSON.stringify(claim));
  const key = await importPrivateKey(env.FIREBASE_PRIVATE_KEY);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned));
  const jwt = unsigned + "." + b64url(sig);

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt,
    }),
  });
  if (!res.ok) throw new Error("Firebase auth failed: " + (await res.text()));
  const data = await res.json();
  _cachedToken = { token: data.access_token, exp: now + (data.expires_in || 3600) };
  return _cachedToken.token;
}

async function firebasePut(env, key, bytes, contentType) {
  const token = await getAccessToken(env);
  const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(env.FIREBASE_STORAGE_BUCKET)}/o?uploadType=media&name=${encodeURIComponent(key)}`;
  const res = await fetch(url, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      "content-type": contentType || "application/octet-stream",
    },
    body: bytes,
  });
  if (!res.ok) throw new Error("Firebase upload failed: " + (await res.text()));
  return res.json();
}

async function firebaseGet(env, key) {
  const token = await getAccessToken(env);
  const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(env.FIREBASE_STORAGE_BUCKET)}/o/${encodeURIComponent(key)}?alt=media`;
  const res = await fetch(url, { headers: { Authorization: "Bearer " + token } });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error("Firebase download failed: " + (await res.text()));
  return res; // Response with the raw file body
}

async function firebaseDelete(env, key) {
  const token = await getAccessToken(env);
  const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(env.FIREBASE_STORAGE_BUCKET)}/o/${encodeURIComponent(key)}`;
  await fetch(url, { method: "DELETE", headers: { Authorization: "Bearer " + token } });
}

// ===== existing helpers (unchanged) =====
const corsHeaders = {};
const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{"content-type":"application/json; charset=utf-8", ...corsHeaders}});
const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map(x=>x.toString(16).padStart(2,"0")).join("");
async function sha(text) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(text))); }
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({name:"PBKDF2", salt:enc.encode(salt), iterations:100000, hash:"SHA-256"}, key, 256);
  return b64(bits);
}
function cookieValue(request, name) {
  const all=request.headers.get("Cookie")||"";
  const item=all.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return item ? decodeURIComponent(item.slice(name.length+1)) : "";
}
async function adminId(request, env) {
  const token=cookieValue(request,"tp_session");
  if(!token) return null;
  const row=await env.DB.prepare("SELECT admin_id, expires_at FROM sessions WHERE token_hash=?").bind(await sha(token)).first();
  if(!row || row.expires_at < Date.now()) return null;
  return row.admin_id;
}
async function body(request) { try{return await request.json()}catch{return {}} }
const fields=["roll_no","student_name","father_name","dob","trade_code","trade_name","admission_year","iti_code","iti_name","shift","unit_name","exam_center_address","workshop_name","total_max_marks","total_marks_secured","total_marks","result_date","result_status"];
async function readTrainee(env,id) {
  const trainee=await env.DB.prepare("SELECT * FROM trainees WHERE id=?").bind(id).first();
  if(!trainee) return null;
  const marks=await env.DB.prepare("SELECT serial_no,year_label,subject_name,max_marks,marks_secured,max_marks_other FROM trainee_marks WHERE trainee_id=? ORDER BY id").bind(id).all();
  trainee.marks=marks.results||[];
  if(trainee.photo_key) trainee.photo_url="/api/photo/"+encodeURIComponent(trainee.photo_key);
  return trainee;
}
export async function onRequest({request, env}) {
  const url=new URL(request.url), path=url.pathname.replace(/^\/api\/?/,"");
  const method=request.method;
  try {
    if(path==="setup" && method==="POST") {
      const data=await body(request);
      if(!env.SETUP_KEY || data.setup_key!==env.SETUP_KEY) return json({error:"Setup key galat hai."},403);
      const exists=await env.DB.prepare("SELECT COUNT(*) AS n FROM admins").first();
      if(exists.n>0) return json({error:"Admin pehle se bana hua hai."},409);
      if(!data.username || !data.password || data.password.length<12) return json({error:"Username aur kam se kam 12 character password zaroori hai."},400);
      const salt=crypto.randomUUID()+crypto.randomUUID();
      const hash=await passwordHash(data.password,salt);
      await env.DB.prepare("INSERT INTO admins(username,password_hash,salt) VALUES(?,?,?)").bind(data.username,hash,salt).run();
      return json({ok:true,message:"Admin account ban gaya. Setup key remove kar dein."});
    }
    if(path==="login" && method==="POST") {
      const data=await body(request);
      const admin=await env.DB.prepare("SELECT * FROM admins WHERE username=?").bind(data.username||"").first();
      if(!admin || await passwordHash(data.password||"",admin.salt)!==admin.password_hash) return json({error:"Username ya password galat hai."},401);
      const token=crypto.randomUUID()+crypto.randomUUID();
      await env.DB.prepare("INSERT INTO sessions(token_hash,admin_id,expires_at) VALUES(?,?,?)").bind(await sha(token),admin.id,Date.now()+7*86400000).run();
      return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":`tp_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`}});
    }
    if(path==="logout" && method==="POST") {
      const token=cookieValue(request,"tp_session");
      if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(token)).run();
      return new Response(JSON.stringify({ok:true}),{headers:{"content-type":"application/json","set-cookie":"tp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"}});
    }
    if(path.startsWith("photo/") && method==="GET") {
      const key=decodeURIComponent(path.slice(6));
      const fbRes=await firebaseGet(env,key);
      if(!fbRes) return new Response("Not found",{status:404});
      const contentType=fbRes.headers.get("content-type")||"image/jpeg";
      return new Response(fbRes.body,{headers:{"content-type":contentType,"cache-control":"public, max-age=3600"}});
    }
    if(path==="public" && method==="GET") {
      const token=url.searchParams.get("t");
      const row=await env.DB.prepare("SELECT * FROM trainees WHERE token=?").bind(token||"").first();
      if(!row) return json({error:"Record nahi mila."},404);
      const marks=await env.DB.prepare("SELECT serial_no,year_label,subject_name,max_marks,marks_secured,max_marks_other FROM trainee_marks WHERE trainee_id=? ORDER BY id").bind(row.id).all();
      if(row.photo_key) row.photo_url="/api/photo/"+encodeURIComponent(row.photo_key);
      row.marks=marks.results||[];
      delete row.id; delete row.photo_key;
      return json(row);
    }
    const aid=await adminId(request,env);
    if(!aid) return json({error:"Login required."},401);
    if(path==="me" && method==="GET") return json({ok:true});
    if(path==="students" && method==="GET") {
      const q=url.searchParams.get("q")||"";
      const result=await env.DB.prepare("SELECT id,token,roll_no,student_name,trade_name,result_status,photo_key FROM trainees WHERE roll_no LIKE ? OR student_name LIKE ? ORDER BY id DESC LIMIT 300").bind("%"+q+"%","%"+q+"%").all();
      return json({students:(result.results||[]).map(x=>({...x,photo_url:x.photo_key?"/api/photo/"+encodeURIComponent(x.photo_key):null}))});
    }
    if(path==="student" && method==="GET") {
      const id=Number(url.searchParams.get("id"));
      const r=await readTrainee(env,id);
      return r?json(r):json({error:"Record nahi mila."},404);
    }
    if(path==="student" && method==="POST") {
      const data=await body(request);
      if(!data.roll_no || !data.student_name) return json({error:"Roll Number aur Student Name required hain."},400);
      const id=Number(data.id)||0;
      let token=id?(await env.DB.prepare("SELECT token FROM trainees WHERE id=?").bind(id).first())?.token:null;
      if(id && !token) return json({error:"Record nahi mila."},404);
      if(!token) token=crypto.randomUUID().replaceAll("-","")+crypto.randomUUID().replaceAll("-","");
      const values=fields.map(k=>String(data[k]??""));
      if(id) {
        await env.DB.prepare("UPDATE trainees SET "+fields.map(k=>k+"=?").join(",")+",updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(...values,id).run();
        await env.DB.prepare("DELETE FROM trainee_marks WHERE trainee_id=?").bind(id).run();
      } else {
        const cols=["token","name",...fields].join(",");
const qs=["?","?",...fields.map(()=>"?")].join(",");
const res=await env.DB.prepare(`INSERT INTO trainees(${cols}) VALUES(${qs})`).bind(token,String(data.student_name),...values).run();
        data.id=res.meta.last_row_id;
      }
      const studentId=id||data.id;
      if(data.photo_data && data.photo_data.startsWith("data:image/")) {
        const match=data.photo_data.match(/^data:(image\/(?:jpeg|png|webp));base64,(.+)$/);
        if(match) {
          const key=`students/${token}.${match[1].split("/")[1].replace("jpeg","jpg")}`;
          await firebasePut(env,key,unb64(match[2]),match[1]);
          await env.DB.prepare("UPDATE trainees SET photo_key=? WHERE id=?").bind(key,studentId).run();
        }
      }
      const arr=Array.isArray(data.marks)?data.marks:[];
      for(const m of arr) await env.DB.prepare("INSERT INTO trainee_marks(trainee_id,serial_no,year_label,subject_name,max_marks,marks_secured,max_marks_other) VALUES(?,?,?,?,?,?,?)").bind(studentId,m.serial_no||"",m.year_label||"",m.subject_name||"",m.max_marks||"",m.marks_secured||"",m.max_marks_other||"").run();
      return json({ok:true,id:studentId,token});
    }
    if(path==="student" && method==="DELETE") {
      const data=await body(request);
      const r=await env.DB.prepare("SELECT photo_key FROM trainees WHERE id=?").bind(Number(data.id)).first();
      if(r?.photo_key) await firebaseDelete(env,r.photo_key);
      await env.DB.prepare("DELETE FROM trainees WHERE id=?").bind(Number(data.id)).run();
      return json({ok:true});
    }
    if(path==="result" && method==="GET") {
      const roll=url.searchParams.get("roll")||"";
      const r=await env.DB.prepare("SELECT token FROM trainees WHERE roll_no=? LIMIT 1").bind(roll).first();
      return r?json({token:r.token}):json({error:"Roll Number nahi mila."},404);
    }
    return json({error:"Not found"},404);
  } catch(e) { return json({error:"Server error",detail:String(e?.message||e)},500); }
}
