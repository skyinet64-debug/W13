const { getSql, ensureTables, getSessionMember, readJsonBody } = require('./_db');

module.exports = async function handler(req, res) {
  try {
    await ensureTables();
    const member = await getSessionMember(req);
    if (!member) {
      return res.status(401).json({ error: '請先登入會員' });
    }

    const sql = getSql();

    if (req.method === 'GET') {
      const pets = await sql`
        SELECT id, name, species, size, note, created_at
        FROM pets
        WHERE member_id = ${member.id}
        ORDER BY created_at DESC, id DESC
      `;
      return res.status(200).json({ pets });
    }

    if (req.method === 'POST') {
      const body = await readJsonBody(req);
      const name = String(body.name || '').trim().slice(0, 50);
      const species = String(body.species || '').trim().slice(0, 30);
      const size = String(body.size || '').trim().slice(0, 20);
      const note = String(body.note || '').trim().slice(0, 300);

      if (!name || !species || !size) {
        return res.status(400).json({ error: '請填寫毛孩名字、種類和體型' });
      }

      const inserted = await sql`
        INSERT INTO pets (member_id, name, species, size, note)
        VALUES (${member.id}, ${name}, ${species}, ${size}, ${note})
        RETURNING id, name, species, size, note, created_at
      `;
      return res.status(201).json({ pet: inserted[0] });
    }

    if (req.method === 'DELETE') {
      const id = Number(req.query.id);
      if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({ error: '毛孩編號不正確' });
      }

      const deleted = await sql`
        DELETE FROM pets
        WHERE id = ${id} AND member_id = ${member.id}
        RETURNING id
      `;
      if (deleted.length === 0) {
        return res.status(404).json({ error: '找不到這筆毛孩資料，或沒有權限刪除' });
      }
      return res.status(200).json({ ok: true, id });
    }

    res.setHeader('Allow', 'GET, POST, DELETE');
    return res.status(405).json({ error: '不支援的請求方式' });
  } catch (err) {
    console.error('pets error:', err);
    return res.status(500).json({ error: '伺服器暫時忙碌中，請稍後再試' });
  }
};
