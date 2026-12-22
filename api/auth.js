const {
  getSql,
  ensureTables,
  hashPassword,
  verifyPassword,
  createSession,
  getSessionMember,
  deleteSession,
  setSessionCookie,
  clearSessionCookie,
  readJsonBody,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    await ensureTables();

    if (req.method === 'GET') {
      const member = await getSessionMember(req);
      if (!member) {
        return res.status(200).json({ loggedIn: false, member: null });
      }
      return res.status(200).json({
        loggedIn: true,
        member: {
          id: member.id,
          email: member.email,
          displayName: member.display_name || member.email.split('@')[0],
        },
      });
    }

    if (req.method !== 'POST') {
      res.setHeader('Allow', 'GET, POST');
      return res.status(405).json({ error: '不支援的請求方式' });
    }

    const body = await readJsonBody(req);
    const action = String(body.action || '').trim();

    if (action === 'logout') {
      await deleteSession(req);
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (action === 'register') {
      const displayName = String(body.displayName || '').trim().slice(0, 40);
      if (!email || !email.includes('@')) {
        return res.status(400).json({ error: '請輸入正確的 Email' });
      }
      if (password.length < 6) {
        return res.status(400).json({ error: '密碼至少需要 6 個字' });
      }

      const sql = getSql();
      const existing = await sql`SELECT id FROM members WHERE email = ${email} LIMIT 1`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '這個 Email 已經註冊過了，請直接登入' });
      }

      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO members (email, password_hash, display_name)
        VALUES (${email}, ${passwordHash}, ${displayName || email.split('@')[0]})
        RETURNING id, email, display_name
      `;
      const member = inserted[0];
      const token = await createSession(member.id);
      setSessionCookie(res, token);

      return res.status(201).json({
        ok: true,
        member: {
          id: member.id,
          email: member.email,
          displayName: member.display_name,
        },
      });
    }

    if (action === 'login') {
      if (!email || !password) {
        return res.status(400).json({ error: '請輸入 Email 和密碼' });
      }
      const sql = getSql();
      const rows = await sql`
        SELECT id, email, password_hash, display_name
        FROM members
        WHERE email = ${email}
        LIMIT 1
      `;
      const member = rows[0];
      if (!member || !verifyPassword(password, member.password_hash)) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }

      const token = await createSession(member.id);
      setSessionCookie(res, token);

      return res.status(200).json({
        ok: true,
        member: {
          id: member.id,
          email: member.email,
          displayName: member.display_name || member.email.split('@')[0],
        },
      });
    }

    return res.status(400).json({ error: '未知的操作' });
  } catch (err) {
    console.error('auth error:', err);
    return res.status(500).json({ error: '伺服器暫時忙碌中，請稍後再試' });
  }
};
