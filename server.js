require('dotenv').config({quiet:true});
const express=require('express'),sql=require('mssql'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
 multer=require('multer'),mail=require('nodemailer'),limit=require('express-rate-limit'),
 crypto=require('crypto'),path=require('path'),fs=require('fs');
const E=process.env;
if(!E.JWT_SECRET||E.JWT_SECRET.length<24)throw Error('ضع JWT_SECRET طويل (24 حرف على الأقل) في .env');
let pool;
const db=async(q,p={})=>{pool??=await sql.connect({server:E.DB_SERVER,port:+E.DB_PORT||1433,user:E.DB_USER,password:E.DB_PASSWORD,database:'LifeMakersDakahlia',options:{trustServerCertificate:true}});
 const r=pool.request();for(const k in p)r.input(k,p[k]);return (await r.query(q)).recordset||[]};
const fail=(res,m,c=400)=>res.status(c).json({error:m});
const text=(v,max)=>typeof v==='string'&&v.trim()&&v.length<=max?v.trim():null;
const goodPass=p=>typeof p==='string'&&p.length>=8&&p.length<=72;

if(process.argv[2]==='create-admin'){(async()=>{
 const [,,,email,password,name]=process.argv;
 if(!email||!goodPass(password)||!name)throw Error('npm run admin -- email password "الاسم"');
 await db('INSERT Admins(FullName,Email,PasswordHash) VALUES(@n,@e,@h)',{n:name,e:email.toLowerCase(),h:await bcrypt.hash(password,12)});
 console.log('تم إنشاء الأدمن');process.exit()})().catch(e=>{console.error(e.message);process.exit(1)})}
else{
const app=express();app.use(express.json({limit:'50kb'}));
app.use(express.static(path.join(__dirname,'../frontend')));
app.use('/api/auth',limit({windowMs:15*60e3,limit:30,message:{error:'محاولات كثيرة، انتظر 15 دقيقة'}}));
const sign=(id,role)=>({token:jwt.sign({id,role},E.JWT_SECRET,{expiresIn:'8h'}),role});
const auth=(...roles)=>async(req,res,next)=>{
 try{req.u=jwt.verify((req.headers.authorization||'').slice(7),E.JWT_SECRET)}catch{return fail(res,'سجل الدخول من جديد',401)}
 const [a]=await db(`SELECT IsActive FROM ${req.u.role==='admin'?'Admins':'Users'} WHERE Id=@id`,{id:req.u.id});
 if(!a?.IsActive)return fail(res,'الحساب موقوف',401);
 if(roles.length&&!roles.includes(req.u.role))return fail(res,'غير مسموح',403);next()};
const vol=auth('volunteer'),adm=auth('admin');

app.post('/api/auth/register',async(req,res)=>{
 const b=req.body,n=text(b.name,150),e=text(b.email,254)?.toLowerCase();
 if(!n||!/^01[0125]\d{8}$/.test(b.phone)||!/^\S+@\S+\.\S+$/.test(e||''))return fail(res,'راجع الاسم ورقم الهاتف والإيميل');
 if(!goodPass(b.password)||b.password!==b.confirm)return fail(res,'كلمة المرور 8 أحرف على الأقل ومتطابقة');
 try{const [u]=await db('INSERT Users(FullName,Phone,Email,PasswordHash) OUTPUT inserted.Id VALUES(@n,@p,@e,@h)',{n,p:b.phone,e,h:await bcrypt.hash(b.password,12)});res.json(sign(u.Id,'volunteer'))}
 catch(x){if([2627,2601].includes(x.number))return fail(res,'الهاتف أو الإيميل مسجل بالفعل');throw x}});

app.post('/api/auth/login',async(req,res)=>{
 const id=text(req.body.id,254),pw=req.body.password;if(!id||typeof pw!=='string')return fail(res,'أدخل البيانات');
 const admin=id.includes('@');
 const [u]=await db(admin?'SELECT * FROM Admins WHERE Email=@id':'SELECT * FROM Users WHERE Phone=@id',{id});
 if(!u||!u.IsActive||!await bcrypt.compare(pw,u.PasswordHash))return fail(res,'بيانات الدخول غير صحيحة',401);
 res.json(sign(u.Id,admin?'admin':'volunteer'))});

app.post('/api/auth/forgot',async(req,res)=>{
 const e=text(req.body.email,254)?.toLowerCase();if(!e)return fail(res,'أدخل الإيميل');
 res.json({message:'لو الإيميل مسجل هيوصلك كود خلال دقيقة'});
 try{const [u]=await db(`SELECT Id FROM Users WHERE Email=@e AND NOT EXISTS(SELECT 1 FROM PasswordResetOTPs o WHERE o.UserId=Users.Id AND o.CreatedAt>DATEADD(SECOND,-60,SYSUTCDATETIME()))`,{e});
  if(!u)return;const code=String(crypto.randomInt(100000,1000000));
  await db(`UPDATE PasswordResetOTPs SET UsedAt=SYSUTCDATETIME() WHERE UserId=@u AND UsedAt IS NULL;
   INSERT PasswordResetOTPs(UserId,CodeHash,ExpiresAt) VALUES(@u,@h,DATEADD(MINUTE,10,SYSUTCDATETIME()))`,{u:u.Id,h:await bcrypt.hash(code,10)});
  await mail.createTransport({service:'gmail',auth:{user:E.SMTP_USER,pass:E.SMTP_PASS}}).sendMail({from:E.SMTP_USER,to:e,subject:'كود استعادة كلمة المرور',text:`الكود: ${code}\nصالح لمدة 10 دقائق.`});
 }catch(x){console.error(x.message)}});

app.post('/api/auth/reset',async(req,res)=>{
 const {email,code,password}=req.body;if(!goodPass(password))return fail(res,'كلمة المرور 8 أحرف على الأقل');
 const [o]=await db(`UPDATE o SET Attempts=Attempts+1 OUTPUT inserted.Id,inserted.UserId,inserted.CodeHash FROM PasswordResetOTPs o JOIN Users u ON u.Id=o.UserId
  WHERE u.Email=@e AND o.UsedAt IS NULL AND o.Attempts<5 AND o.ExpiresAt>SYSUTCDATETIME()`,{e:String(email).toLowerCase()});
 if(!o||!await bcrypt.compare(String(code),o.CodeHash))return fail(res,'الكود غير صحيح أو انتهت صلاحيته');
 const done=await db(`SET XACT_ABORT ON;BEGIN TRAN;
  UPDATE PasswordResetOTPs SET UsedAt=SYSUTCDATETIME() WHERE Id=@o AND UsedAt IS NULL;
  IF @@ROWCOUNT=1 BEGIN UPDATE Users SET PasswordHash=@h WHERE Id=@u;SELECT 1 ok END;COMMIT`,{o:o.Id,u:o.UserId,h:await bcrypt.hash(password,12)});
 done.length?res.json({message:'تم تغيير كلمة المرور'}):fail(res,'الكود مستخدم')});

app.get('/api/lookups',auth(),async(q,res)=>res.json({files:await db('SELECT Id,Name FROM MainFiles WHERE IsActive=1'),campaigns:await db('SELECT Id,Name FROM Campaigns WHERE IsActive=1')}));

const acts=`SELECT a.Id,u.FullName,u.Phone,CONVERT(char(10),a.ActivityDate,23) d,a.Hours,a.ActivityType,a.Description,a.Location,a.Notes,a.Status,m.Name FileName,c.Name Campaign,
 (SELECT TOP 1 Reason FROM ActivityApprovals p WHERE p.ActivityId=a.Id ORDER BY p.Id DESC) Reason,
 (SELECT STRING_AGG(CAST(Id AS varchar(max)),',') FROM ActivityImages i WHERE i.ActivityId=a.Id) Images
 FROM VolunteerActivities a JOIN Users u ON u.Id=a.UserId JOIN MainFiles m ON m.Id=a.MainFileId JOIN Campaigns c ON c.Id=a.CampaignId`;

app.get('/api/me',vol,async(req,res)=>{const p={u:req.u.id};
 const [user]=await db('SELECT FullName,Phone,Email FROM Users WHERE Id=@u',p);
 const regs=await db(`SELECT r.Status,r.MainFileId,r.CampaignId,m.Name FileName,c.Name Campaign FROM VolunteerRegistrations r JOIN MainFiles m ON m.Id=r.MainFileId JOIN Campaigns c ON c.Id=r.CampaignId WHERE r.UserId=@u AND r.Status IN('current','pending')`,p);
 res.json({user,regs,activities:await db(acts+' WHERE a.UserId=@u ORDER BY a.ActivityDate DESC',p),notes:await db('SELECT TOP 10 Title,Body FROM Notifications WHERE UserId=@u ORDER BY Id DESC',p)})});

app.post('/api/choice',vol,async(req,res)=>{
 try{await db(`INSERT VolunteerRegistrations(UserId,MainFileId,CampaignId,Status) SELECT @u,@f,@c,
  CASE WHEN EXISTS(SELECT 1 FROM VolunteerRegistrations WHERE UserId=@u AND Status='current') THEN 'pending' ELSE 'current' END`,{u:req.u.id,f:+req.body.file,c:+req.body.campaign});res.json({})}
 catch(x){fail(res,[2627,2601].includes(x.number)?'عندك طلب تغيير قيد المراجعة':'اختيار غير صالح')}});

const dir=path.join(__dirname,'uploads');fs.mkdirSync(dir,{recursive:true});
const types={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
const upload=multer({storage:multer.diskStorage({destination:dir,filename:(q,f,cb)=>cb(null,crypto.randomUUID()+types[f.mimetype])}),
 limits:{fileSize:5e6,files:5},fileFilter:(q,f,cb)=>cb(null,!!types[f.mimetype])});

app.post('/api/activities',vol,upload.array('images',5),async(req,res)=>{
 const b=req.body||{},files=req.files||[];
 try{const p={u:req.u.id,d:b.date,s:b.start,e:b.end,t:text(b.type,100),x:text(b.description,2000),l:text(b.location,250),n:text(b.notes,1000),f:+b.file,c:+b.campaign};
  if(!p.t||!p.x||!p.l||!/^\d{4}-\d\d-\d\d$/.test(p.d)||new Date(p.d)>new Date(Date.now()+864e5))throw Error();
  const [a]=await db(`INSERT VolunteerActivities(UserId,MainFileId,CampaignId,ActivityDate,StartTime,EndTime,ActivityType,Description,Location,Notes) OUTPUT inserted.Id VALUES(@u,@f,@c,@d,@s,@e,@t,@x,@l,@n)`,p);
  for(const f of files)await db('INSERT ActivityImages(ActivityId,FilePath) VALUES(@a,@f)',{a:a.Id,f:f.filename});
  res.json({})}
 catch{files.forEach(f=>fs.rmSync(f.path,{force:true}));fail(res,'راجع بيانات النزولة')}});

app.get('/api/images/:id',auth(),async(req,res)=>{
 const [i]=await db('SELECT i.FilePath,a.UserId FROM ActivityImages i JOIN VolunteerActivities a ON a.Id=i.ActivityId WHERE i.Id=@i',{i:+req.params.id||0});
 if(!i||(req.u.role!=='admin'&&i.UserId!==req.u.id))return fail(res,'غير موجود',404);
 res.sendFile(path.join(dir,path.basename(i.FilePath)))});

app.get('/api/admin',adm,async(q,res)=>res.json({
 activities:await db(acts+` ORDER BY CASE a.Status WHEN 'pending' THEN 0 ELSE 1 END,a.ActivityDate DESC`),
 users:await db(`SELECT u.Id,u.FullName,u.Phone,u.Email,u.IsActive,m.Name FileName,c.Name Campaign,
  (SELECT COUNT(*) FROM VolunteerActivities a WHERE a.UserId=u.Id) n,(SELECT ISNULL(SUM(Hours),0) FROM VolunteerActivities a WHERE a.UserId=u.Id AND Status='approved') h
  FROM Users u LEFT JOIN VolunteerRegistrations r ON r.UserId=u.Id AND r.Status='current' LEFT JOIN MainFiles m ON m.Id=r.MainFileId LEFT JOIN Campaigns c ON c.Id=r.CampaignId`),
 requests:await db(`SELECT r.Id,u.FullName,m.Name FileName,c.Name Campaign FROM VolunteerRegistrations r JOIN Users u ON u.Id=r.UserId JOIN MainFiles m ON m.Id=r.MainFileId JOIN Campaigns c ON c.Id=r.CampaignId WHERE r.Status='pending'`)}));

app.post('/api/admin/activity/:id',adm,async(req,res)=>{
 const ok=req.body.approve===true,reason=text(req.body.reason,500);if(!ok&&!reason)return fail(res,'اكتب سبب الرفض');
 await db(`SET XACT_ABORT ON;BEGIN TRAN;DECLARE @u INT;
  UPDATE VolunteerActivities SET Status=@s,@u=UserId WHERE Id=@i AND Status='pending';
  IF @u IS NOT NULL BEGIN INSERT ActivityApprovals(ActivityId,AdminId,Decision,Reason) VALUES(@i,@a,@s,@r);
  INSERT Notifications(UserId,Title,Body) VALUES(@u,@t,ISNULL(@r,N'تم احتساب ساعاتك'));END;COMMIT`,
  {i:+req.params.id,s:ok?'approved':'rejected',a:req.u.id,r:ok?null:reason,t:ok?'تم اعتماد النزولة':'تم رفض النزولة'});res.json({})});

app.post('/api/admin/request/:id',adm,async(req,res)=>{
 await db(`SET XACT_ABORT ON;BEGIN TRAN;DECLARE @u INT=(SELECT UserId FROM VolunteerRegistrations WHERE Id=@i AND Status='pending');
  IF @u IS NOT NULL BEGIN IF @ok=1 UPDATE VolunteerRegistrations SET Status='replaced' WHERE UserId=@u AND Status='current';
  UPDATE VolunteerRegistrations SET Status=IIF(@ok=1,'current','rejected'),ReviewedBy=@a,ReviewedAt=SYSUTCDATETIME() WHERE Id=@i;
  INSERT Notifications(UserId,Title,Body) VALUES(@u,N'طلب تغيير الملف/الحملة',IIF(@ok=1,N'تمت الموافقة',N'تم الرفض'));END;COMMIT`,{i:+req.params.id,a:req.u.id,ok:req.body.approve===true?1:0});res.json({})});

app.post('/api/admin/user/:id',adm,async(req,res)=>{await db('UPDATE Users SET IsActive=1-IsActive WHERE Id=@i',{i:+req.params.id});res.json({})});

const lists={files:'MainFiles',campaigns:'Campaigns'};
const dup=(x,res,m)=>{if([2627,2601].includes(x.number))return fail(res,m);throw x};
app.get('/api/admin/lists',adm,async(q,res)=>res.json({files:await db('SELECT * FROM MainFiles'),campaigns:await db('SELECT * FROM Campaigns')}));
app.post('/api/admin/list/:kind',adm,async(req,res)=>{const t=lists[req.params.kind],n=text(req.body.name,120);if(!t)return fail(res,'غير موجود',404);
 try{if(req.body.id)await db(`UPDATE ${t} SET IsActive=1-IsActive WHERE Id=@i`,{i:+req.body.id});else if(n)await db(`INSERT ${t}(Name) VALUES(@n)`,{n});else return fail(res,'اكتب الاسم');res.json({})}catch(x){dup(x,res,'الاسم موجود')}});
app.post('/api/admin/edit/:id',adm,async(req,res)=>{const n=text(req.body.name,150),p=req.body.phone,e=text(req.body.email,254)?.toLowerCase();
 if(!n||!/^01[0125]\d{8}$/.test(p)||!/^\S+@\S+\.\S+$/.test(e||''))return fail(res,'راجع البيانات');
 try{await db('UPDATE Users SET FullName=@n,Phone=@p,Email=@e WHERE Id=@i',{n,p,e,i:+req.params.id});res.json({})}catch(x){dup(x,res,'الهاتف أو الإيميل مستخدم')}});
app.post('/api/admin/notify',adm,async(req,res)=>{const t=text(req.body.title,150),b=text(req.body.body,600);if(!t||!b)return fail(res,'اكتب العنوان والنص');
 await db('INSERT Notifications(UserId,Title,Body) SELECT Id,@t,@b FROM Users WHERE IsActive=1',{t,b});res.json({})});
app.post('/api/admin/password',adm,async(req,res)=>{const {old,password}=req.body;const [a]=await db('SELECT PasswordHash FROM Admins WHERE Id=@i',{i:req.u.id});
 if(!goodPass(password)||!await bcrypt.compare(String(old),a.PasswordHash))return fail(res,'كلمة المرور الحالية خطأ أو الجديدة أقل من 8');
 await db('UPDATE Admins SET PasswordHash=@h WHERE Id=@i',{h:await bcrypt.hash(password,12),i:req.u.id});res.json({})});
app.post('/api/me/photo',vol,upload.single('photo'),async(req,res)=>{if(!req.file)return fail(res,'اختار صورة JPG أو PNG');
 await db('UPDATE Users SET PhotoPath=@f WHERE Id=@u',{f:req.file.filename,u:req.u.id});res.json({})});
app.get('/api/photo/:id',auth(),async(req,res)=>{const id=req.params.id==='me'?req.u.id:+req.params.id||0;
 if(req.u.role!=='admin'&&id!==req.u.id)return fail(res,'غير مسموح',403);
 const [u]=await db('SELECT PhotoPath FROM Users WHERE Id=@i',{i:id});u?.PhotoPath?res.sendFile(path.join(dir,path.basename(u.PhotoPath))):res.status(404).end()});

app.use((e,req,res,next)=>{console.error(e.message);fail(res,'حصل خطأ، حاول تاني',e.status||(e.code?.startsWith?.('LIMIT')?400:500))});
app.listen(E.PORT||3000,()=>console.log('http://localhost:'+(E.PORT||3000)))}
