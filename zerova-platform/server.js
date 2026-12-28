import express from "express";
import multer from "multer";
import pg from "pg";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, CreateMultipartUploadCommand, UploadPartCommand, CompleteMultipartUploadCommand, AbortMultipartUploadCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const app=express(), {Pool}=pg, here=path.dirname(fileURLToPath(import.meta.url));
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:5});
const s3=new S3Client({region:process.env.S3_REGION,endpoint:process.env.S3_ENDPOINT,forcePathStyle:true,credentials:{accessKeyId:process.env.S3_ACCESS_KEY_ID,secretAccessKey:process.env.S3_SECRET_ACCESS_KEY}});
const bucket=process.env.S3_BUCKET||"zerova-app-files", secret=process.env.SESSION_SECRET, adminPassword=process.env.ADMIN_PASSWORD;
app.disable("x-powered-by");app.use(express.json({limit:"32kb"}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:90*1024*1024}});
const MAX_UPLOAD_BYTES=2*1024*1024*1024, PART_SIZE=10*1024*1024;
const sign=value=>crypto.createHmac("sha256",secret).update(value).digest("base64url");
let adminTableReady;
function ensureAdminTable(){if(!adminTableReady)adminTableReady=pool.query("CREATE TABLE IF NOT EXISTS zerova_admin_credentials (id INTEGER PRIMARY KEY CHECK (id=1), password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");return adminTableReady}
function hashPassword(password,salt){return crypto.scryptSync(password,salt,64).toString("hex")}
function safeEqualHex(a,b){const x=Buffer.from(a||"","hex"),y=Buffer.from(b||"","hex");return x.length===y.length&&x.length>0&&crypto.timingSafeEqual(x,y)}
async function verifyAdminPassword(password){await ensureAdminTable();const {rows}=await pool.query("SELECT password_salt,password_hash FROM zerova_admin_credentials WHERE id=1");if(rows.length)return safeEqualHex(hashPassword(password,rows[0].password_salt),rows[0].password_hash);return typeof adminPassword==="string"&&password===adminPassword}

function session(req,res,next){const raw=req.cookies?.zv_admin||"";const [payload,sig]=raw.split(".");if(!payload||!sig||!secret)return res.status(401).json({error:"يرجى تسجيل الدخول."});const expected=sign(payload);const a=Buffer.from(sig),b=Buffer.from(expected);if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(401).json({error:"جلسة غير صالحة."});try{if(JSON.parse(Buffer.from(payload,"base64url").toString()).exp<Date.now())throw 0;next()}catch{return res.status(401).json({error:"انتهت الجلسة. سجل الدخول مجدداً."})}}
app.use((req,res,next)=>{const c=req.headers.cookie||"";req.cookies=Object.fromEntries(c.split(";").map(v=>v.trim().split("=")).filter(x=>x.length===2).map(([k,v])=>[k,decodeURIComponent(v)]));next()});
app.get("/health",(req,res)=>res.json({ok:true,service:"ZEROVA TECHNOLOGY",databaseConfigured:Boolean(process.env.DATABASE_URL),storageConfigured:Boolean(process.env.S3_ACCESS_KEY_ID&&process.env.S3_SECRET_ACCESS_KEY)}));
app.post("/api/login",async(req,res)=>{try{if(!secret)return res.status(503).json({error:"إعدادات الإدارة غير مكتملة."});if(typeof req.body.password!=="string"||!await verifyAdminPassword(req.body.password))return res.status(401).json({error:"كلمة المرور غير صحيحة."});const payload=Buffer.from(JSON.stringify({exp:Date.now()+8*60*60*1000})).toString("base64url");res.cookie("zv_admin",payload+"."+sign(payload),{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:8*60*60*1000});res.json({ok:true})}catch(e){res.status(503).json({error:"تعذر التحقق من كلمة المرور حالياً."})}});
app.post("/api/logout",(req,res)=>{res.clearCookie("zv_admin",{httpOnly:true,secure:true,sameSite:"strict",path:"/"});res.json({ok:true})});
app.get("/api/session",session,(req,res)=>res.json({ok:true}));
app.post("/api/admin/password",session,async(req,res)=>{try{const current=String(req.body.currentPassword||""),next=String(req.body.newPassword||""),confirm=String(req.body.confirmPassword||"");if(next.length<12)return res.status(400).json({error:"اجعل كلمة المرور الجديدة 12 حرفاً على الأقل."});if(next.length>256)return res.status(400).json({error:"كلمة المرور طويلة أكثر من اللازم."});if(next!==confirm)return res.status(400).json({error:"تأكيد كلمة المرور غير مطابق."});if(next===current)return res.status(400).json({error:"اختر كلمة مرور مختلفة عن الحالية."});if(!await verifyAdminPassword(current))return res.status(401).json({error:"كلمة المرور الحالية غير صحيحة."});await ensureAdminTable();const salt=crypto.randomBytes(16).toString("hex"),passwordHash=hashPassword(next,salt);await pool.query("INSERT INTO zerova_admin_credentials(id,password_salt,password_hash,updated_at) VALUES(1,$1,$2,NOW()) ON CONFLICT(id) DO UPDATE SET password_salt=EXCLUDED.password_salt,password_hash=EXCLUDED.password_hash,updated_at=NOW()",[salt,passwordHash]);res.json({ok:true,message:"تم تغيير كلمة المرور بنجاح."})}catch(e){res.status(500).json({error:"تعذر تغيير كلمة المرور. حاول مجدداً."})}});
app.get("/api/apps",async(req,res)=>{try{const {rows}=await pool.query("SELECT id,name,category,platform AS platform,description,download_key,created_at FROM zerova_apps ORDER BY created_at DESC");res.json({apps:rows.map(x=>({...x,download_url:x.download_key.startsWith("https://")?x.download_key:"/download/"+encodeURIComponent(x.download_key.split("/").pop())}))})}catch(e){res.status(500).json({error:"تعذر تحميل التطبيقات."})}});

// Large-file uploads: browser sends parts directly to Neon Object Storage.
app.post("/api/uploads/multipart",session,async(req,res)=>{let key;try{
 const {name,fileName,contentType,fileSize,category,platform,description}=req.body||{};
 if(!String(name||"").trim())return res.status(400).json({error:"اسم التطبيق مطلوب."});
 if(!Number.isFinite(Number(fileSize))||Number(fileSize)<=90*1024*1024||Number(fileSize)>MAX_UPLOAD_BYTES)return res.status(400).json({error:"حجم الملف يجب أن يكون أكبر من 90 MB ولا يتجاوز 2 GB."});
 const ext=path.extname(String(fileName||"")).replace(/[^.a-zA-Z0-9]/g,"").slice(0,12);
 key="apps/"+crypto.randomUUID()+ext;
 const created=await s3.send(new CreateMultipartUploadCommand({Bucket:bucket,Key:key,ContentType:String(contentType||"application/octet-stream")}));
 await pool.query("CREATE TABLE IF NOT EXISTS zerova_upload_sessions (id TEXT PRIMARY KEY, upload_id TEXT NOT NULL, object_key TEXT NOT NULL, app_name TEXT NOT NULL, category TEXT, platform TEXT, description TEXT, file_name TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())");
 const id=crypto.randomUUID();
 await pool.query("INSERT INTO zerova_upload_sessions(id,upload_id,object_key,app_name,category,platform,description,file_name) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",[id,created.UploadId,key,String(name).trim(),category||"ZEROVA APPS",platform||"Web",description||"",String(fileName||"download")]);
 res.json({id,uploadId:created.UploadId,key,partSize:PART_SIZE});
 }catch(e){if(key)await s3.send(new AbortMultipartUploadCommand({Bucket:bucket,Key:key,UploadId:req.body?.uploadId||""})).catch(()=>{});res.status(500).json({error:"تعذر بدء الرفع المجزأ."})}});
app.post("/api/uploads/sign-part",session,async(req,res)=>{try{
 const {id,partNumber}=req.body||{};const n=Number(partNumber);
 if(!Number.isInteger(n)||n<1||n>1000)return res.status(400).json({error:"رقم جزء غير صالح."});
 const {rows}=await pool.query("SELECT upload_id,object_key FROM zerova_upload_sessions WHERE id=$1",[id]);
 if(!rows.length)return res.status(404).json({error:"جلسة الرفع غير موجودة."});
 const url=await getSignedUrl(s3,new UploadPartCommand({Bucket:bucket,Key:rows[0].object_key,UploadId:rows[0].upload_id,PartNumber:n}),{expiresIn:900});
 res.json({url});
 }catch(e){res.status(500).json({error:"تعذر تجهيز جزء الملف للرفع."})}});
app.post("/api/uploads/complete",session,async(req,res)=>{try{
 const {id,parts}=req.body||{};if(!Array.isArray(parts)||!parts.length)return res.status(400).json({error:"أجزاء الملف غير مكتملة."});
 const {rows}=await pool.query("SELECT * FROM zerova_upload_sessions WHERE id=$1",[id]);if(!rows.length)return res.status(404).json({error:"جلسة الرفع غير موجودة."});
 const row=rows[0],ordered=parts.map(p=>({PartNumber:Number(p.PartNumber),ETag:String(p.ETag||"")})).sort((a,b)=>a.PartNumber-b.PartNumber);
 if(ordered.some((p,i)=>!Number.isInteger(p.PartNumber)||p.PartNumber!==i+1||!p.ETag))return res.status(400).json({error:"بيانات أجزاء الملف غير صحيحة."});
 await s3.send(new CompleteMultipartUploadCommand({Bucket:bucket,Key:row.object_key,UploadId:row.upload_id,MultipartUpload:{Parts:ordered}}));
 const idApp=crypto.randomUUID();
 await pool.query("INSERT INTO zerova_apps(id,name,category,platform,description,download_key,file_name,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",[idApp,row.app_name,row.category,row.platform,row.description,row.object_key,row.file_name,Date.now()]);
 await pool.query("DELETE FROM zerova_upload_sessions WHERE id=$1",[id]);res.json({ok:true,id:idApp});
 }catch(e){res.status(500).json({error:"تعذر إكمال رفع الملف. أعد المحاولة أو ارفع الملف مجدداً."})}});
app.post("/api/uploads/abort",session,async(req,res)=>{try{const {rows}=await pool.query("DELETE FROM zerova_upload_sessions WHERE id=$1 RETURNING upload_id,object_key",[req.body?.id]);if(rows.length)await s3.send(new AbortMultipartUploadCommand({Bucket:bucket,Key:rows[0].object_key,UploadId:rows[0].upload_id}));res.json({ok:true})}catch(e){res.status(500).json({error:"تعذر إلغاء الرفع."})}});

app.post("/api/apps",session,upload.single("file"),async(req,res)=>{const client=await pool.connect();let key=null;try{const name=String(req.body.name||"").trim();if(!name)return res.status(400).json({error:"اسم التطبيق مطلوب."});if(!req.file&&!String(req.body.download_url||"").startsWith("https://"))return res.status(400).json({error:"ارفع ملفاً أو أدخل رابط HTTPS."});let downloadKey=String(req.body.download_url||"").trim();let fileName="";if(req.file){const ext=path.extname(req.file.originalname).replace(/[^.a-zA-Z0-9]/g,"").slice(0,12);key="apps/"+crypto.randomUUID()+ext;fileName=req.file.originalname;await s3.send(new PutObjectCommand({Bucket:bucket,Key:key,Body:req.file.buffer,ContentType:req.file.mimetype||"application/octet-stream"}));downloadKey=key;}const id=crypto.randomUUID();await client.query("INSERT INTO zerova_apps(id,name,category,platform,description,download_key,file_name,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",[id,name,req.body.category||"ZEROVA APPS",req.body.platform||"Web",req.body.description||"",downloadKey,fileName,Date.now()]);res.json({ok:true,id})}catch(e){if(key)await s3.send(new DeleteObjectCommand({Bucket:bucket,Key:key})).catch(()=>{});res.status(500).json({error:"تعذر نشر التطبيق. حاول مجدداً."})}finally{client.release()}});
app.delete("/api/apps/:id",session,async(req,res)=>{try{const {rows}=await pool.query("DELETE FROM zerova_apps WHERE id=$1 RETURNING download_key",[req.params.id]);if(!rows.length)return res.status(404).json({error:"التطبيق غير موجود."});if(rows[0].download_key&&!rows[0].download_key.startsWith("https://"))await s3.send(new DeleteObjectCommand({Bucket:bucket,Key:rows[0].download_key})).catch(()=>{});res.json({ok:true})}catch{res.status(500).json({error:"تعذر حذف التطبيق."})}});
app.get("/download/:key",async(req,res)=>{try{const key="apps/"+path.basename(req.params.key);const {rows}=await pool.query("SELECT file_name FROM zerova_apps WHERE download_key=$1",[key]);if(!rows.length)return res.status(404).send("File not found");const obj=await s3.send(new GetObjectCommand({Bucket:bucket,Key:key}));res.setHeader("Content-Type",obj.ContentType||"application/octet-stream");res.setHeader("Content-Disposition",`attachment; filename*=UTF-8''${encodeURIComponent(rows[0].file_name||"download")}`);obj.Body.pipe(res)}catch{res.status(404).send("File not found")}});

const GAME_STATS_SQL=`CREATE TABLE IF NOT EXISTS zerova_game_stats (
 id INTEGER PRIMARY KEY CHECK (id=1),
 plays BIGINT NOT NULL DEFAULT 0,
 android_downloads BIGINT NOT NULL DEFAULT 0,
 ios_launches BIGINT NOT NULL DEFAULT 0,
 pc_downloads BIGINT NOT NULL DEFAULT 0,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`;
let gameStatsReady;
async function ensureGameStats(){if(!gameStatsReady)gameStatsReady=pool.query(GAME_STATS_SQL).then(()=>pool.query("INSERT INTO zerova_game_stats(id) VALUES(1) ON CONFLICT(id) DO NOTHING"));return gameStatsReady}
app.get("/api/game-stats",async(req,res)=>{try{await ensureGameStats();const {rows}=await pool.query("SELECT plays,android_downloads,ios_launches,pc_downloads FROM zerova_game_stats WHERE id=1");res.set("Cache-Control","no-store");res.json(rows[0]||{plays:0,android_downloads:0,ios_launches:0,pc_downloads:0})}catch(e){res.status(200).json({plays:0,android_downloads:0,ios_launches:0,pc_downloads:0,statsUnavailable:true})}});
app.post("/api/game-event",async(req,res)=>{try{const event=String(req.body?.event||"");const columns={play:"plays",ios:"ios_launches"};const column=columns[event];if(!column)return res.status(400).json({error:"حدث غير صالح."});await ensureGameStats();await pool.query(`UPDATE zerova_game_stats SET ${column}=${column}+1,updated_at=NOW() WHERE id=1`);res.json({ok:true})}catch(e){res.status(503).json({error:"تعذر تحديث الإحصاءات."})}});
app.get("/game-download/:platform",async(req,res)=>{const builds={android:{file:"strike_arena-mobile.html",name:"STRIKE_ARENA_ANDROID.html",column:"android_downloads"},pc:{file:"strike_arena-pc.html",name:"STRIKE_ARENA_PC.html",column:"pc_downloads"}};const build=builds[req.params.platform];if(!build)return res.status(404).send("Build not found");try{const remote="https://raw.githubusercontent.com/mbc10max-svg/strike-arena-server/main/"+build.file;const response=await fetch(remote,{headers:{"User-Agent":"ZEROVA-Game-Downloads"}});if(!response.ok)throw new Error("Build source unavailable");const bytes=Buffer.from(await response.arrayBuffer());if(!bytes.length)throw new Error("Empty build");await ensureGameStats();await pool.query(`UPDATE zerova_game_stats SET ${build.column}=${build.column}+1,updated_at=NOW() WHERE id=1`);res.set({"Content-Type":"text/html; charset=utf-8","Content-Disposition":`attachment; filename="${build.name}"`,"Content-Length":String(bytes.length),"Cache-Control":"no-store"});res.send(bytes)}catch(e){res.status(502).send("تعذر تجهيز ملف اللعبة حالياً. يمكنك تشغيلها مباشرة من الموقع.")}});

app.use(express.static(path.join(here,"public"),{extensions:["html"]}));app.use((req,res)=>res.sendFile(path.join(here,"public","index.html")));
const port=process.env.PORT||10000;app.listen(port,"0.0.0.0",()=>console.log("ZEROVA platform listening on "+port));