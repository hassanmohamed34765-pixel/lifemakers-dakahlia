require('dotenv').config({ quiet: true });
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const mail = require('nodemailer');
const limit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const E = process.env;
if (!E.JWT_SECRET || E.JWT_SECRET.length < 24) {
  throw Error('ضع JWT_SECRET طويل (24 حرف على الأقل) في .env');
}

const pool = new Pool(
  E.DATABASE_URL
    ? {
        connectionString: E.DATABASE_URL,
        ssl: E.DB_SSL === 'false' ? false : { rejectUnauthorized: false },
      }
    : {
        host: E.DB_HOST || E.DB_SERVER,
        port: +(E.DB_PORT || 5432),
        user: E.DB_USER,
        password: E.DB_PASSWORD,
        database: E.DB_NAME || 'postgres',
        ssl: E.DB_SSL === 'true' ? { rejectUnauthorized: false } : false,
      }
);

const toPgQuery = (q, p = {}) => {
  const keys = Object.keys(p);
  const values = [];
  let textSql = q;
  for (const k of keys) {
    values.push(p[k]);
    const idx = values.length;
    textSql = textSql.replace(new RegExp(`@${k}\\b`, 'g'), `$${idx}`);
  }
  return { textSql, values };
};

const db = async (q, p = {}) => {
  const { textSql, values } = toPgQuery(q, p);
  const res = await pool.query(textSql, values);
  return res.rows || [];
};

const withTx = async (fn) => {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const txDb = async (q, p = {}) => {
      const { textSql, values } = toPgQuery(q, p);
      const res = await client.query(textSql, values);
      return res.rows || [];
    };
    const out = await fn(txDb);
    await client.query('COMMIT');
    return out;
  } catch (e) {
    try { await client.query('ROLLBACK'); } catch {}
    throw e;
  } finally {
    client.release();
  }
};

const isDup = (x) => x?.code === '23505';
const fail = (res, m, c = 400) => res.status(c).json({ error: m });
const text = (v, max) => (typeof v === 'string' && v.trim() && v.length <= max ? v.trim() : null);
const goodPass = (p) => typeof p === 'string' && p.length >= 8 && p.length <= 72;

if (process.argv[2] === 'create-admin') {
  (async () => {
    const [, , , email, password, name] = process.argv;
    if (!email || !goodPass(password) || !name) {
      throw Error('npm run admin -- email password "الاسم"');
    }
    await db(
      'INSERT INTO admins (full_name, email, password_hash) VALUES (@n, @e, @h)',
      { n: name, e: email.toLowerCase(), h: await bcrypt.hash(password, 12) }
    );
    console.log('تم إنشاء الأدمن');
    await pool.end();
    process.exit(0);
  })().catch((e) => {
    console.error(e.message);
    process.exit(1);
  });
} else {
  const app = express();
  app.use(express.json({ limit: '50kb' }));

  const frontendDir = fs.existsSync(path.join(__dirname, '../frontend'))
    ? path.join(__dirname, '../frontend')
    : __dirname;
  app.use(express.static(frontendDir));

  app.use(
    '/api/auth',
    limit({
      windowMs: 15 * 60e3,
      limit: 30,
      message: { error: 'محاولات كثيرة، انتظر 15 دقيقة' },
    })
  );

  const sign = (id, role) => ({
    token: jwt.sign({ id, role }, E.JWT_SECRET, { expiresIn: '8h' }),
    role,
  });

  const auth = (...roles) => async (req, res, next) => {
    try {
      req.u = jwt.verify((req.headers.authorization || '').slice(7), E.JWT_SECRET);
    } catch {
      return fail(res, 'سجل الدخول من جديد', 401);
    }
    const table = req.u.role === 'admin' ? 'admins' : 'users';
    const [a] = await db(`SELECT is_active FROM ${table} WHERE id = @id`, { id: req.u.id });
    if (!a?.is_active) return fail(res, 'الحساب موقوف', 401);
    if (roles.length && !roles.includes(req.u.role)) return fail(res, 'غير مسموح', 403);
    next();
  };

  const vol = auth('volunteer');
  const adm = auth('admin');

  app.post('/api/auth/register', async (req, res) => {
    const b = req.body || {};
    const n = text(b.name, 150);
    const e = text(b.email, 254)?.toLowerCase();
    if (!n || !/^01[0125]\d{8}$/.test(b.phone) || !/^\S+@\S+\.\S+$/.test(e || '')) {
      return fail(res, 'راجع الاسم ورقم الهاتف والإيميل');
    }
    if (!goodPass(b.password) || b.password !== b.confirm) {
      return fail(res, 'كلمة المرور 8 أحرف على الأقل ومتطابقة');
    }
    try {
      const [u] = await db(
        'INSERT INTO users (full_name, phone, email, password_hash) VALUES (@n, @p, @e, @h) RETURNING id',
        { n, p: b.phone, e, h: await bcrypt.hash(b.password, 12) }
      );
      res.json(sign(u.id, 'volunteer'));
    } catch (x) {
      if (isDup(x)) return fail(res, 'الهاتف أو الإيميل مسجل بالفعل');
      throw x;
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const id = text(req.body?.id, 254);
    const pw = req.body?.password;
    if (!id || typeof pw !== 'string') return fail(res, 'أدخل البيانات');
    const isAdmin = id.includes('@');
    const [u] = await db(
      isAdmin ? 'SELECT * FROM admins WHERE email = @id' : 'SELECT * FROM users WHERE phone = @id',
      { id: isAdmin ? id.toLowerCase() : id }
    );
    if (!u || !u.is_active || !(await bcrypt.compare(pw, u.password_hash))) {
      return fail(res, 'بيانات الدخول غير صحيحة', 401);
    }
    res.json(sign(u.id, isAdmin ? 'admin' : 'volunteer'));
  });

  app.post('/api/auth/forgot', async (req, res) => {
    const e = text(req.body?.email, 254)?.toLowerCase();
    if (!e) return fail(res, 'أدخل الإيميل');
    res.json({ message: 'لو الإيميل مسجل هيوصلك كود خلال دقيقة' });
    try {
      const [u] = await db(
        `SELECT id FROM users u
         WHERE email = @e
           AND NOT EXISTS (
             SELECT 1 FROM password_reset_otps o
             WHERE o.user_id = u.id AND o.created_at > NOW() - INTERVAL '60 seconds'
           )`,
        { e }
      );
      if (!u) return;
      const code = String(crypto.randomInt(100000, 1000000));
      const h = await bcrypt.hash(code, 10);
      await withTx(async (tx) => {
        await tx(
          'UPDATE password_reset_otps SET used_at = NOW() WHERE user_id = @u AND used_at IS NULL',
          { u: u.id }
        );
        await tx(
          `INSERT INTO password_reset_otps (user_id, code_hash, expires_at)
           VALUES (@u, @h, NOW() + INTERVAL '10 minutes')`,
          { u: u.id, h }
        );
      });
      await mail
        .createTransport({ service: 'gmail', auth: { user: E.SMTP_USER, pass: E.SMTP_PASS } })
        .sendMail({
          from: E.SMTP_USER,
          to: e,
          subject: 'كود استعادة كلمة المرور',
          text: `الكود: ${code}\nصالح لمدة 10 دقائق.`,
        });
    } catch (x) {
      console.error(x.message);
    }
  });

  app.post('/api/auth/reset', async (req, res) => {
    const { email, code, password } = req.body || {};
    if (!goodPass(password)) return fail(res, 'كلمة المرور 8 أحرف على الأقل');
    const [o] = await db(
      `UPDATE password_reset_otps o
       SET attempts = o.attempts + 1
       FROM users u
       WHERE u.id = o.user_id
         AND u.email = @e
         AND o.used_at IS NULL
         AND o.attempts < 5
         AND o.expires_at > NOW()
       RETURNING o.id, o.user_id, o.code_hash`,
      { e: String(email || '').toLowerCase() }
    );
    if (!o || !(await bcrypt.compare(String(code), o.code_hash))) {
      return fail(res, 'الكود غير صحيح أو انتهت صلاحيته');
    }
    const newHash = await bcrypt.hash(password, 12);
    const ok = await withTx(async (tx) => {
      const updated = await tx(
        'UPDATE password_reset_otps SET used_at = NOW() WHERE id = @o AND used_at IS NULL RETURNING id',
        { o: o.id }
      );
      if (!updated.length) return false;
      await tx('UPDATE users SET password_hash = @h WHERE id = @u', { h: newHash, u: o.user_id });
      return true;
    });
    ok ? res.json({ message: 'تم تغيير كلمة المرور' }) : fail(res, 'الكود مستخدم');
  });

  app.get('/api/lookups', auth(), async (req, res) =>
    res.json({
      files: await db('SELECT id AS "Id", name AS "Name" FROM main_files WHERE is_active = TRUE'),
      campaigns: await db('SELECT id AS "Id", name AS "Name" FROM campaigns WHERE is_active = TRUE'),
    })
  );

  const acts = `
    SELECT
      a.id AS "Id",
      u.full_name AS "FullName",
      u.phone AS "Phone",
      TO_CHAR(a.activity_date, 'YYYY-MM-DD') AS d,
      a.hours AS "Hours",
      a.activity_type AS "ActivityType",
      a.description AS "Description",
      a.location AS "Location",
      a.notes AS "Notes",
      a.status AS "Status",
      m.name AS "FileName",
      c.name AS "Campaign",
      (SELECT reason FROM activity_approvals p WHERE p.activity_id = a.id ORDER BY p.id DESC LIMIT 1) AS "Reason",
      (SELECT STRING_AGG(id::text, ',') FROM activity_images i WHERE i.activity_id = a.id) AS "Images"
    FROM volunteer_activities a
    JOIN users u ON u.id = a.user_id
    JOIN main_files m ON m.id = a.main_file_id
    JOIN campaigns c ON c.id = a.campaign_id
  `;

  app.get('/api/me', vol, async (req, res) => {
    const p = { u: req.u.id };
    const [user] = await db(
      'SELECT full_name AS "FullName", phone AS "Phone", email AS "Email" FROM users WHERE id = @u',
      p
    );
    const regs = await db(
      `SELECT r.status AS "Status", r.main_file_id AS "MainFileId", r.campaign_id AS "CampaignId",
              m.name AS "FileName", c.name AS "Campaign"
       FROM volunteer_registrations r
       JOIN main_files m ON m.id = r.main_file_id
       JOIN campaigns c ON c.id = r.campaign_id
       WHERE r.user_id = @u AND r.status IN ('current', 'pending')`,
      p
    );
    res.json({
      user,
      regs,
      activities: await db(`${acts} WHERE a.user_id = @u ORDER BY a.activity_date DESC`, p),
      notes: await db(
        'SELECT title AS "Title", body AS "Body" FROM notifications WHERE user_id = @u ORDER BY id DESC LIMIT 10',
        p
      ),
    });
  });

  app.post('/api/choice', vol, async (req, res) => {
    try {
      await db(
        `INSERT INTO volunteer_registrations (user_id, main_file_id, campaign_id, status)
         SELECT @u, @f, @c,
           CASE WHEN EXISTS (
             SELECT 1 FROM volunteer_registrations WHERE user_id = @u AND status = 'current'
           ) THEN 'pending' ELSE 'current' END`,
        { u: req.u.id, f: +req.body?.file, c: +req.body?.campaign }
      );
      res.json({});
    } catch (x) {
      fail(res, isDup(x) ? 'عندك طلب تغيير قيد المراجعة' : 'اختيار غير صالح');
    }
  });

  const dir = path.join(__dirname, 'uploads');
  fs.mkdirSync(dir, { recursive: true });
  const types = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' };
  const upload = multer({
    storage: multer.diskStorage({
      destination: dir,
      filename: (q, f, cb) => cb(null, crypto.randomUUID() + types[f.mimetype]),
    }),
    limits: { fileSize: 5e6, files: 5 },
    fileFilter: (q, f, cb) => cb(null, !!types[f.mimetype]),
  });

  app.post('/api/activities', vol, upload.array('images', 5), async (req, res) => {
    const b = req.body || {};
    const files = req.files || [];
    try {
      const p = {
        u: req.u.id,
        d: b.date,
        s: b.start,
        e: b.end,
        t: text(b.type, 100),
        x: text(b.description, 2000),
        l: text(b.location, 250),
        n: text(b.notes, 1000),
        f: +b.file,
        c: +b.campaign,
      };
      if (
        !p.t ||
        !p.x ||
        !p.l ||
        !/^\d{4}-\d\d-\d\d$/.test(p.d) ||
        new Date(p.d) > new Date(Date.now() + 864e5)
      ) {
        throw Error();
      }
      await withTx(async (tx) => {
        const [a] = await tx(
          `INSERT INTO volunteer_activities
             (user_id, main_file_id, campaign_id, activity_date, start_time, end_time, activity_type, description, location, notes)
           VALUES (@u, @f, @c, @d, @s, @e, @t, @x, @l, @n)
           RETURNING id`,
          p
        );
        for (const f of files) {
          await tx('INSERT INTO activity_images (activity_id, file_path) VALUES (@a, @f)', {
            a: a.id,
            f: f.filename,
          });
        }
      });
      res.json({});
    } catch {
      files.forEach((f) => fs.rmSync(f.path, { force: true }));
      fail(res, 'راجع بيانات النزولة');
    }
  });

  app.get('/api/images/:id', auth(), async (req, res) => {
    const [i] = await db(
      `SELECT i.file_path, a.user_id
       FROM activity_images i
       JOIN volunteer_activities a ON a.id = i.activity_id
       WHERE i.id = @i`,
      { i: +req.params.id || 0 }
    );
    if (!i || (req.u.role !== 'admin' && i.user_id !== req.u.id)) {
      return fail(res, 'غير موجود', 404);
    }
    res.sendFile(path.join(dir, path.basename(i.file_path)));
  });

  app.get('/api/admin', adm, async (req, res) =>
    res.json({
      activities: await db(
        `${acts} ORDER BY CASE a.status WHEN 'pending' THEN 0 ELSE 1 END, a.activity_date DESC`
      ),
      users: await db(`
        SELECT
          u.id AS "Id",
          u.full_name AS "FullName",
          u.phone AS "Phone",
          u.email AS "Email",
          u.is_active AS "IsActive",
          m.name AS "FileName",
          c.name AS "Campaign",
          (SELECT COUNT(*) FROM volunteer_activities a WHERE a.user_id = u.id) AS n,
          (SELECT COALESCE(SUM(hours), 0) FROM volunteer_activities a WHERE a.user_id = u.id AND status = 'approved') AS h
        FROM users u
        LEFT JOIN volunteer_registrations r ON r.user_id = u.id AND r.status = 'current'
        LEFT JOIN main_files m ON m.id = r.main_file_id
        LEFT JOIN campaigns c ON c.id = r.campaign_id
      `),
      requests: await db(`
        SELECT r.id AS "Id", u.full_name AS "FullName", m.name AS "FileName", c.name AS "Campaign"
        FROM volunteer_registrations r
        JOIN users u ON u.id = r.user_id
        JOIN main_files m ON m.id = r.main_file_id
        JOIN campaigns c ON c.id = r.campaign_id
        WHERE r.status = 'pending'
      `),
    })
  );

  app.post('/api/admin/activity/:id', adm, async (req, res) => {
    const ok = req.body?.approve === true;
    const reason = text(req.body?.reason, 500);
    if (!ok && !reason) return fail(res, 'اكتب سبب الرفض');
    const status = ok ? 'approved' : 'rejected';
    await withTx(async (tx) => {
      const [a] = await tx(
        `UPDATE volunteer_activities SET status = @s
         WHERE id = @i AND status = 'pending'
         RETURNING user_id`,
        { i: +req.params.id, s: status }
      );
      if (a) {
        await tx(
          `INSERT INTO activity_approvals (activity_id, admin_id, decision, reason)
           VALUES (@i, @a, @s, @r)`,
          { i: +req.params.id, a: req.u.id, s: status, r: ok ? null : reason }
        );
        await tx(
          'INSERT INTO notifications (user_id, title, body) VALUES (@u, @t, @b)',
          {
            u: a.user_id,
            t: ok ? 'تم اعتماد النزولة' : 'تم رفض النزولة',
            b: ok ? 'تم احتساب ساعاتك' : reason,
          }
        );
      }
    });
    res.json({});
  });

  app.post('/api/admin/request/:id', adm, async (req, res) => {
    const ok = req.body?.approve === true;
    await withTx(async (tx) => {
      const [r] = await tx(
        "SELECT user_id FROM volunteer_registrations WHERE id = @i AND status = 'pending'",
        { i: +req.params.id }
      );
      if (r) {
        if (ok) {
          await tx(
            "UPDATE volunteer_registrations SET status = 'replaced' WHERE user_id = @u AND status = 'current'",
            { u: r.user_id }
          );
        }
        await tx(
          `UPDATE volunteer_registrations
           SET status = @s, reviewed_by = @a, reviewed_at = NOW()
           WHERE id = @i`,
          { i: +req.params.id, a: req.u.id, s: ok ? 'current' : 'rejected' }
        );
        await tx(
          'INSERT INTO notifications (user_id, title, body) VALUES (@u, @t, @b)',
          {
            u: r.user_id,
            t: 'طلب تغيير الملف/الحملة',
            b: ok ? 'تمت الموافقة' : 'تم الرفض',
          }
        );
      }
    });
    res.json({});
  });

  app.post('/api/admin/user/:id', adm, async (req, res) => {
    await db('UPDATE users SET is_active = NOT is_active WHERE id = @i', { i: +req.params.id });
    res.json({});
  });

  const lists = { files: 'main_files', campaigns: 'campaigns' };
  const dup = (x, res, m) => {
    if (isDup(x)) return fail(res, m);
    throw x;
  };

  app.get('/api/admin/lists', adm, async (req, res) =>
    res.json({
      files: await db('SELECT id AS "Id", name AS "Name", is_active AS "IsActive" FROM main_files'),
      campaigns: await db('SELECT id AS "Id", name AS "Name", is_active AS "IsActive" FROM campaigns'),
    })
  );

  app.post('/api/admin/list/:kind', adm, async (req, res) => {
    const t = lists[req.params.kind];
    const n = text(req.body?.name, 120);
    if (!t) return fail(res, 'غير موجود', 404);
    try {
      if (req.body?.id) {
        await db(`UPDATE ${t} SET is_active = NOT is_active WHERE id = @i`, { i: +req.body.id });
      } else if (n) {
        await db(`INSERT INTO ${t} (name) VALUES (@n)`, { n });
      } else {
        return fail(res, 'اكتب الاسم');
      }
      res.json({});
    } catch (x) {
      dup(x, res, 'الاسم موجود');
    }
  });

  app.post('/api/admin/edit/:id', adm, async (req, res) => {
    const n = text(req.body?.name, 150);
    const p = req.body?.phone;
    const e = text(req.body?.email, 254)?.toLowerCase();
    if (!n || !/^01[0125]\d{8}$/.test(p) || !/^\S+@\S+\.\S+$/.test(e || '')) {
      return fail(res, 'راجع البيانات');
    }
    try {
      await db(
        'UPDATE users SET full_name = @n, phone = @p, email = @e WHERE id = @i',
        { n, p, e, i: +req.params.id }
      );
      res.json({});
    } catch (x) {
      dup(x, res, 'الهاتف أو الإيميل مستخدم');
    }
  });

  app.post('/api/admin/notify', adm, async (req, res) => {
    const t = text(req.body?.title, 150);
    const b = text(req.body?.body, 600);
    if (!t || !b) return fail(res, 'اكتب العنوان والنص');
    await db(
      'INSERT INTO notifications (user_id, title, body) SELECT id, @t, @b FROM users WHERE is_active = TRUE',
      { t, b }
    );
    res.json({});
  });

  app.post('/api/admin/password', adm, async (req, res) => {
    const { old, password } = req.body || {};
    const [a] = await db('SELECT password_hash FROM admins WHERE id = @i', { i: req.u.id });
    if (!goodPass(password) || !(await bcrypt.compare(String(old), a.password_hash))) {
      return fail(res, 'كلمة المرور الحالية خطأ أو الجديدة أقل من 8');
    }
    await db('UPDATE admins SET password_hash = @h WHERE id = @i', {
      h: await bcrypt.hash(password, 12),
      i: req.u.id,
    });
    res.json({});
  });

  app.post('/api/me/photo', vol, upload.single('photo'), async (req, res) => {
    if (!req.file) return fail(res, 'اختار صورة JPG أو PNG');
    await db('UPDATE users SET photo_path = @f WHERE id = @u', {
      f: req.file.filename,
      u: req.u.id,
    });
    res.json({});
  });

  app.get('/api/photo/:id', auth(), async (req, res) => {
    const id = req.params.id === 'me' ? req.u.id : +req.params.id || 0;
    if (req.u.role !== 'admin' && id !== req.u.id) return fail(res, 'غير مسموح', 403);
    const [u] = await db('SELECT photo_path FROM users WHERE id = @i', { i: id });
    u?.photo_path
      ? res.sendFile(path.join(dir, path.basename(u.photo_path)))
      : res.status(404).end();
  });

  app.use((e, req, res, next) => {
    console.error(e.message);
    fail(res, 'حصل خطأ، حاول تاني', e.status || (e.code?.startsWith?.('LIMIT') ? 400 : 500));
  });

  app.listen(E.PORT || 3000, () => console.log('http://localhost:' + (E.PORT || 3000)));
}
