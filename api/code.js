const { initializeApp, cert, getApps } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore } = require('firebase-admin/firestore');
const nodemailer = require('nodemailer');
const crypto = require('crypto');

const hash = (uid, code) => crypto.createHash('sha256').update(uid + ':' + code).digest('hex');

module.exports = async (req, res) => {
  if (req.method !== 'POST') return res.status(405).json({ error: 'method' });
  try {
    if (!getApps().length) initializeApp({ credential: cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    const { uid, email } = await getAuth().verifyIdToken(token);
    const db = getFirestore(), ref = db.doc('codes/' + uid);
    const { action, code } = req.body || {};
    const now = Date.now(), day = new Date().toISOString().slice(0, 10);

    if (action === 'send') {
      const fresh = String(crypto.randomInt(0, 10000)).padStart(4, '0');
      await db.runTransaction(async tx => {
        const d = (await tx.get(ref)).data() || {};
        const count = d.day === day ? d.count : 0;
        if (now - (d.sent || 0) < 60000) throw new Error('wait');
        if (count >= 5) throw new Error('limit');
        tx.set(ref, { hash: hash(uid, fresh), exp: now + 600000, tries: 0, sent: now, day, count: count + 1 });
      });
      const mail = nodemailer.createTransport({ service: 'gmail', auth: { user: process.env.GMAIL_USER, pass: process.env.GMAIL_APP_PASSWORD } });
      await mail.sendMail({
        from: `"دَوري Dawri" <${process.env.GMAIL_USER}>`, to: email,
        subject: `${fresh} : رمز تأكيد دَوري`,
        text: `رمز التأكيد / Code de vérification : ${fresh}\nصالح لمدة 10 دقائق. Valable 10 minutes.`
      });
      return res.json({ ok: true });
    }

    const result = await db.runTransaction(async tx => {
      const d = (await tx.get(ref)).data();
      if (!d || !d.hash || now > d.exp || d.tries >= 5) return 'expired';
      if (d.hash !== hash(uid, String(code))) { tx.update(ref, { tries: d.tries + 1 }); return 'badotp'; }
      tx.update(ref, { hash: null });
      return 'ok';
    });
    if (result !== 'ok') return res.status(400).json({ error: result });
    await getAuth().updateUser(uid, { emailVerified: true });
    return res.json({ ok: true });
  } catch (e) {
    const known = ['wait', 'limit'].includes(e.message);
    if (!known) console.error(e);
    return res.status(known ? 429 : 500).json({ error: known ? e.message : 'server' });
  }
};
