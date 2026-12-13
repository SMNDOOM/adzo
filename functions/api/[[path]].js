// Adzo · servidor (Cloudflare Pages Functions + D1)
// Todas las rutas /api/* pasan por aquí. La base de datos llega como env.DB.
// Variables opcionales en Cloudflare (Settings → Variables and Secrets):
//   ADMIN_CLAVE (secreta, mínimo 20 caracteres), CONTACTO_WHATSAPP, CONTACTO_EMAIL, NEQUI_COBRO, RESPONSABLE

const DIA = 864e5;
const ITER = 20000;          // iteraciones PBKDF2 para contraseñas (subir con el plan pago de Workers)
const PRUEBA_DIAS = 30;
const GRACIA_DIAS = 5;
const PRECIO = 20000;
const COOKIE = 'adzo_sesion';
const TIPOS = new Set(['products', 'customers', 'sales', 'pays', 'entries', 'supPays', 'adjusts', 'expenses', 'suppliers', 'closes', 'cash']);
const enc = new TextEncoder();
const ALFA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const J = (d, s = 200, h = {}) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...h } });
const err = (m, s = 400) => J({ error: m }, s);
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const str = (v, max) => String(v ?? '').trim().slice(0, max);
const emailOk = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const letras = n => [...rand(n)].map(x => ALFA[x % ALFA.length]).join('');

async function hashPw(pw, sal) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(sal), iterations: ITER }, k, 256));
}
// El PIN (4 números) y el código de recuperación (12 letras al azar) usan SHA-256 con sal:
// el PIN se protege con el bloqueo por intentos, y el código tiene suficiente azar.
const hashPin = (pin, sal) => sha('pin:' + sal + ':' + pin);
const normCod = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const hashRec = (c, sal) => sha('rec:' + sal + ':' + normCod(c));
const nuevoCodRec = () => { const c = letras(12); return c.slice(0, 4) + '-' + c.slice(4, 8) + '-' + c.slice(8); };

function igual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function leerCookie(req) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})'));
  return m ? m[1] : null;
}
const cookieSalir = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;

function estadoPlan(t) {
  const vence = Math.max(t.prueba_hasta || 0, t.pagado_hasta || 0), now = Date.now();
  const estado = now < vence ? 'activo' : now < vence + GRACIA_DIAS * DIA ? 'gracia' : 'vencido';
  return { vence, estado, enPrueba: !(t.pagado_hasta > 0), dias: Math.ceil((vence - now) / DIA) };
}

async function nuevaSesion(DB, u) {
  const tok = hex(rand(32));
  await DB.prepare('INSERT INTO sesiones(token_hash,usuario_id,tienda_id,expira) VALUES(?,?,?,?)')
    .bind(await sha(tok), u.id, u.tienda_id, Date.now() + 30 * DIA).run();
  return `${COOKIE}=${tok}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${30 * 86400}`;
}
async function quien(req, DB) {
  const t = leerCookie(req);
  if (!t) return null;
  const h = await sha(t);
  const r = await DB.prepare('SELECT u.id,u.tienda_id,u.nombre,u.rol,u.email,s.expira FROM sesiones s JOIN usuarios u ON u.id=s.usuario_id WHERE s.token_hash=? AND u.activo=1')
    .bind(h).first();
  if (!r || r.expira < Date.now()) return null;
  r.token_hash = h;
  return r;
}
async function meta(DB, u) {
  const t = await DB.prepare('SELECT id,nombre,codigo,celular,nequi,prueba_hasta,pagado_hasta FROM tiendas WHERE id=?').bind(u.tienda_id).first();
  const us = await DB.prepare('SELECT id,nombre,rol,email,pin_hash IS NOT NULL AS tiene_pin FROM usuarios WHERE tienda_id=? AND activo=1 ORDER BY creado').bind(u.tienda_id).all();
  const dueno = u.rol === 'dueno';
  return {
    yo: { id: u.id, nombre: u.nombre, rol: u.rol, email: u.email || '' },
    tienda: { ...t, ...estadoPlan(t), precio: PRECIO },
    usuarios: us.results.map(x => ({ id: x.id, nombre: x.nombre, rol: x.rol, email: dueno ? (x.email || '') : '', tienePin: !!x.tiene_pin }))
  };
}
async function entrar(DB, userId, extra = {}) {
  const u = await DB.prepare('SELECT id,tienda_id,nombre,rol,email FROM usuarios WHERE id=?').bind(userId).first();
  const c = await nuevaSesion(DB, u);
  return J({ ...(await meta(DB, u)), ...extra }, 200, { 'set-cookie': c });
}
function bloqueado(u) {
  if (u.bloqueado_hasta > Date.now()) return `Demasiados intentos. Espera ${Math.ceil((u.bloqueado_hasta - Date.now()) / 60000)} min y vuelve a intentar.`;
  return null;
}
async function fallo(DB, u) {
  const f = (u.fallos || 0) + 1;
  if (f >= 5) await DB.prepare('UPDATE usuarios SET fallos=0,bloqueado_hasta=? WHERE id=?').bind(Date.now() + 15 * 60000, u.id).run();
  else await DB.prepare('UPDATE usuarios SET fallos=? WHERE id=?').bind(f, u.id).run();
}
const okLogin = (DB, u) => DB.prepare('UPDATE usuarios SET fallos=0,bloqueado_hasta=0 WHERE id=?').bind(u.id).run();

async function rutasAdmin(ruta, m, b, request, env, DB) {
  const clave = env.ADMIN_CLAVE || '';
  if (clave.length < 20) return err('El panel no está activado: falta la variable ADMIN_CLAVE (mínimo 20 caracteres).', 403);
  if (!igual(await sha(request.headers.get('x-admin') || ''), await sha(clave))) {
    await new Promise(r => setTimeout(r, 800));
    return err('Clave incorrecta.', 401);
  }
  if (ruta === 'admin/tiendas' && m === 'GET') {
    const r = await DB.prepare(`SELECT t.id,t.nombre,t.codigo,t.celular,t.creada,t.prueba_hasta,t.pagado_hasta,
      (SELECT email FROM usuarios WHERE tienda_id=t.id AND rol='dueno' AND activo=1 ORDER BY creado LIMIT 1) email,
      (SELECT nombre FROM usuarios WHERE tienda_id=t.id AND rol='dueno' AND activo=1 ORDER BY creado LIMIT 1) dueno,
      (SELECT count(*) FROM registros WHERE tienda_id=t.id AND tipo='sales' AND borrado=0) ventas,
      (SELECT max(actualizado) FROM registros WHERE tienda_id=t.id) ultimo
      FROM tiendas t ORDER BY t.creada DESC`).all();
    return J({ tiendas: r.results.map(t => ({ ...t, ...estadoPlan(t) })), precio: PRECIO });
  }
  if (ruta === 'admin/pago' && m === 'POST') {
    const meses = Math.round(+b.meses);
    if (!(meses >= -12 && meses <= 24) || !meses) return err('Meses no válidos.');
    const t = await DB.prepare('SELECT * FROM tiendas WHERE id=?').bind(str(b.tienda_id, 64)).first();
    if (!t) return err('Tienda no encontrada.', 404);
    const base = meses > 0 ? Math.max(Date.now(), t.prueba_hasta || 0, t.pagado_hasta || 0) : (t.pagado_hasta || Date.now());
    await DB.prepare('UPDATE tiendas SET pagado_hasta=? WHERE id=?').bind(base + meses * 30 * DIA, t.id).run();
    return J({ ok: true });
  }
  if (ruta === 'admin/reset' && m === 'POST') {
    const u = await DB.prepare("SELECT * FROM usuarios WHERE tienda_id=? AND rol='dueno' AND activo=1 AND email IS NOT NULL ORDER BY creado LIMIT 1").bind(str(b.tienda_id, 64)).first();
    if (!u) return err('Esa tienda no tiene un dueño con correo.', 404);
    const temp = letras(10);
    await DB.batch([
      DB.prepare('UPDATE usuarios SET pass_hash=?,fallos=0,bloqueado_hasta=0 WHERE id=?').bind(await hashPw(temp, u.sal), u.id),
      DB.prepare('DELETE FROM sesiones WHERE usuario_id=?').bind(u.id)
    ]);
    return J({ email: u.email, temporal: temp });
  }
  return err('Ruta no encontrada.', 404);
}

export async function onRequest({ request, env }) {
  const DB = env.DB;
  if (!DB) return err('Falta conectar la base de datos (vínculo DB en Cloudflare).', 500);
  const url = new URL(request.url), ruta = url.pathname.replace(/^\/api\/?/, '').replace(/\/$/, ''), m = request.method;
  if (m !== 'GET' && request.headers.get('x-app') !== '1') return err('Solicitud no permitida.', 403);
  let b = {};
  if (m === 'POST' || m === 'PUT') { try { b = await request.json(); } catch (e) { b = {}; } }
  try {
    // ---------- Rutas públicas ----------
    if (ruta === 'config' && m === 'GET') {
      return J({
        whatsapp: str(env.CONTACTO_WHATSAPP, 20).replace(/\D/g, ''), email: str(env.CONTACTO_EMAIL, 120),
        nequi: str(env.NEQUI_COBRO, 20), responsable: str(env.RESPONSABLE, 120), precio: PRECIO, pruebaDias: PRUEBA_DIAS, graciaDias: GRACIA_DIAS
      });
    }
    if (ruta.startsWith('admin/')) return rutasAdmin(ruta, m, b, request, env, DB);

    if (ruta === 'registro' && m === 'POST') {
      const tiendaN = str(b.tienda, 80), nombre = str(b.nombre, 60), email = str(b.email, 120).toLowerCase(), pw = String(b.password || ''), pin = String(b.pin || '');
      if (!tiendaN || !nombre) return err('Escribe el nombre de la tienda y tu nombre.');
      if (!emailOk(email)) return err('Revisa el correo.');
      if (pw.length < 8) return err('La contraseña debe tener al menos 8 caracteres.');
      if (pin && !/^\d{4}$/.test(pin)) return err('El PIN debe tener 4 números.');
      if (b.acepto !== true) return err('Para crear la tienda debes aceptar los términos y la política de datos.');
      if (await DB.prepare('SELECT 1 FROM usuarios WHERE email=?').bind(email).first()) return err('Ya hay una cuenta con ese correo. Entra con él.');
      const tid = crypto.randomUUID(), uid = crypto.randomUUID(), sal = hex(rand(16)), now = Date.now(), rec = nuevoCodRec();
      let cod = letras(6);
      for (let i = 0; i < 6 && await DB.prepare('SELECT 1 FROM tiendas WHERE codigo=?').bind(cod).first(); i++) cod = letras(6);
      await DB.batch([
        DB.prepare('INSERT INTO tiendas(id,nombre,codigo,creada,prueba_hasta,terminos) VALUES(?,?,?,?,?,?)').bind(tid, tiendaN, cod, now, now + PRUEBA_DIAS * DIA, now),
        DB.prepare('INSERT INTO usuarios(id,tienda_id,nombre,rol,email,pass_hash,pin_hash,recup_hash,sal,creado) VALUES(?,?,?,?,?,?,?,?,?,?)')
          .bind(uid, tid, nombre, 'dueno', email, await hashPw(pw, sal), pin ? await hashPin(pin, sal) : null, await hashRec(rec, sal), sal, now)
      ]);
      return entrar(DB, uid, { codigoRecuperacion: rec });
    }
    if (ruta === 'login' && m === 'POST') {
      const email = str(b.email, 120).toLowerCase(), pw = String(b.password || '');
      const u = await DB.prepare('SELECT * FROM usuarios WHERE email=? AND activo=1').bind(email).first();
      if (!u || !u.pass_hash) return err('Correo o contraseña incorrectos.');
      const bl = bloqueado(u); if (bl) return err(bl, 429);
      if (!igual(await hashPw(pw, u.sal), u.pass_hash)) { await fallo(DB, u); return err('Correo o contraseña incorrectos.'); }
      await okLogin(DB, u);
      await DB.prepare('DELETE FROM sesiones WHERE expira<?').bind(Date.now()).run();
      return entrar(DB, u.id);
    }
    if (ruta === 'recuperar' && m === 'POST') {
      const email = str(b.email, 120).toLowerCase(), pw = String(b.password || '');
      if (pw.length < 8) return err('La nueva contraseña debe tener al menos 8 caracteres.');
      const u = await DB.prepare('SELECT * FROM usuarios WHERE email=? AND activo=1').bind(email).first();
      if (!u || !u.recup_hash) return err('Correo o código de recuperación incorrectos.');
      const bl = bloqueado(u); if (bl) return err(bl, 429);
      if (!igual(await hashRec(b.codigo, u.sal), u.recup_hash)) { await fallo(DB, u); return err('Correo o código de recuperación incorrectos.'); }
      const rec = nuevoCodRec();
      await DB.batch([
        DB.prepare('UPDATE usuarios SET pass_hash=?,recup_hash=?,fallos=0,bloqueado_hasta=0 WHERE id=?').bind(await hashPw(pw, u.sal), await hashRec(rec, u.sal), u.id),
        DB.prepare('DELETE FROM sesiones WHERE usuario_id=?').bind(u.id)
      ]);
      return entrar(DB, u.id, { codigoRecuperacion: rec });
    }
    if (ruta === 'perfiles' && m === 'GET') {
      const cod = str(url.searchParams.get('codigo'), 10).toUpperCase();
      const t = await DB.prepare('SELECT id,nombre FROM tiendas WHERE codigo=?').bind(cod).first();
      if (!t) return err('No encontramos una tienda con ese código.', 404);
      const us = await DB.prepare('SELECT id,nombre,rol FROM usuarios WHERE tienda_id=? AND activo=1 AND pin_hash IS NOT NULL ORDER BY creado').bind(t.id).all();
      return J({ tienda: { nombre: t.nombre }, usuarios: us.results });
    }
    if (ruta === 'login-pin' && m === 'POST') {
      const cod = str(b.codigo, 10).toUpperCase(), pin = String(b.pin || '');
      const u = await DB.prepare('SELECT u.* FROM usuarios u JOIN tiendas t ON t.id=u.tienda_id WHERE t.codigo=? AND u.id=? AND u.activo=1')
        .bind(cod, str(b.usuario_id, 64)).first();
      if (!u || !u.pin_hash) return err('Perfil no encontrado.');
      const bl = bloqueado(u); if (bl) return err(bl, 429);
      if (!igual(await hashPin(pin, u.sal), u.pin_hash)) { await fallo(DB, u); return err('PIN incorrecto.'); }
      await okLogin(DB, u);
      return entrar(DB, u.id);
    }
    if (ruta === 'salir' && m === 'POST') {
      const t = leerCookie(request);
      if (t) await DB.prepare('DELETE FROM sesiones WHERE token_hash=?').bind(await sha(t)).run();
      return J({ ok: true }, 200, { 'set-cookie': cookieSalir });
    }

    // ---------- Rutas con sesión ----------
    const u = await quien(request, DB);
    if (!u) return err('Inicia sesión.', 401);
    const dueno = u.rol === 'dueno';

    if (ruta === 'yo' && m === 'GET') return J(await meta(DB, u));

    if (ruta === 'datos' && m === 'GET') {
      const ahora = Date.now(), desde = Math.max(0, +url.searchParams.get('desde') || 0);
      const r = await DB.prepare('SELECT tipo,id,datos,borrado FROM registros WHERE tienda_id=? AND actualizado>?').bind(u.tienda_id, desde).all();
      return J({ ...(await meta(DB, u)), registros: r.results, ahora });
    }

    if (ruta === 'ops' && m === 'POST') {
      const ops = Array.isArray(b.ops) ? b.ops : [];
      if (!ops.length) return J({ ok: true });
      if (ops.length > 40) return err('Demasiados cambios en una sola vez.');
      const t = await DB.prepare('SELECT prueba_hasta,pagado_hasta FROM tiendas WHERE id=?').bind(u.tienda_id).first();
      if (estadoPlan(t).estado === 'vencido') return err('El plan de la tienda venció. Para seguir guardando cambios hay que renovarlo.', 402);
      const now = Date.now(), st = [];
      const putSQL = dueno
        ? `INSERT INTO registros(tienda_id,tipo,id,datos,actualizado,borrado) VALUES(?1,?2,?3,?4,?5,0)
           ON CONFLICT(tienda_id,tipo,id) DO UPDATE SET
           datos=CASE WHEN registros.tipo='products' THEN json_set(excluded.datos,'$.stock',coalesce(json_extract(registros.datos,'$.stock'),0)) ELSE excluded.datos END,
           actualizado=excluded.actualizado, borrado=0`
        : `INSERT INTO registros(tienda_id,tipo,id,datos,actualizado,borrado) VALUES(?1,?2,?3,?4,?5,0)
           ON CONFLICT(tienda_id,tipo,id) DO UPDATE SET
           datos=CASE
             WHEN registros.tipo='products' THEN json_set(excluded.datos,'$.stock',coalesce(json_extract(registros.datos,'$.stock'),0),'$.price',json_extract(registros.datos,'$.price'))
             WHEN registros.tipo='customers' THEN json_set(excluded.datos,'$.limit',json_extract(registros.datos,'$.limit'))
             ELSE excluded.datos END,
           actualizado=excluded.actualizado, borrado=0`;
      for (const o of ops) {
        const tipo = String(o?.tipo || ''), id = String(o?.id || '');
        if (!TIPOS.has(tipo) || !id || id.length > 64) return err('Cambio no válido.');
        if (o.op === 'put') {
          if (!o.datos || typeof o.datos !== 'object' || Array.isArray(o.datos)) return err('Cambio no válido.');
          const d = JSON.stringify(o.datos);
          if (d.length > 20000) return err('Registro demasiado grande.');
          st.push(DB.prepare(putSQL).bind(u.tienda_id, tipo, id, d, now));
        } else if (o.op === 'del') {
          if (!dueno && tipo !== 'cash') return err('Solo el dueño puede borrar.', 403);
          st.push(DB.prepare('UPDATE registros SET borrado=1,actualizado=? WHERE tienda_id=? AND tipo=? AND id=?').bind(now, u.tienda_id, tipo, id));
        } else if (o.op === 'inc') {
          const by = Number(o.by);
          if (tipo !== 'products' || !isFinite(by) || Math.abs(by) > 1e6) return err('Cambio no válido.');
          st.push(DB.prepare("UPDATE registros SET datos=json_set(datos,'$.stock',round(coalesce(json_extract(datos,'$.stock'),0)+?,2)),actualizado=? WHERE tienda_id=? AND tipo='products' AND id=?")
            .bind(by, now, u.tienda_id, id));
        } else return err('Cambio no válido.');
      }
      await DB.batch(st);
      return J({ ok: true, ahora: now });
    }

    if (ruta === 'nuevo-codigo' && m === 'POST') {
      const x = await DB.prepare('SELECT sal,email FROM usuarios WHERE id=?').bind(u.id).first();
      if (!x.email) return err('Tu perfil no tiene correo. Agrégale correo y contraseña primero.');
      const rec = nuevoCodRec();
      await DB.prepare('UPDATE usuarios SET recup_hash=? WHERE id=?').bind(await hashRec(rec, x.sal), u.id).run();
      return J({ codigoRecuperacion: rec });
    }

    if (ruta === 'usuarios' && (m === 'POST' || m === 'DELETE')) {
      if (!dueno) return err('Solo el dueño puede manejar perfiles.', 403);
      if (m === 'DELETE') {
        const id = str(url.searchParams.get('id'), 64);
        if (id === u.id) return err('No puedes eliminar tu propio perfil.');
        const x = await DB.prepare('SELECT rol FROM usuarios WHERE id=? AND tienda_id=? AND activo=1').bind(id, u.tienda_id).first();
        if (!x) return err('Perfil no encontrado.', 404);
        await DB.batch([
          DB.prepare('UPDATE usuarios SET activo=0,email=NULL WHERE id=?').bind(id),
          DB.prepare('DELETE FROM sesiones WHERE usuario_id=?').bind(id)
        ]);
        return J(await meta(DB, u));
      }
      const nombre = str(b.nombre, 60), rol = b.rol === 'dueno' ? 'dueno' : 'empleado', pin = String(b.pin || ''), email = str(b.email, 120).toLowerCase(), pw = String(b.password || '');
      if (!nombre) return err('Escribe el nombre.');
      if (pin && !/^\d{4}$/.test(pin)) return err('El PIN debe tener 4 números.');
      if (email && !emailOk(email)) return err('Revisa el correo.');
      if (pw && pw.length < 8) return err('La contraseña debe tener al menos 8 caracteres.');
      if (pw && !email) return err('Para la contraseña también pon el correo.');
      if (email) {
        const otro = await DB.prepare('SELECT id FROM usuarios WHERE email=?').bind(email).first();
        if (otro && otro.id !== b.id) return err('Ese correo ya está en uso.');
      }
      let extra = {};
      if (b.id) {
        const x = await DB.prepare('SELECT * FROM usuarios WHERE id=? AND tienda_id=? AND activo=1').bind(str(b.id, 64), u.tienda_id).first();
        if (!x) return err('Perfil no encontrado.', 404);
        if (x.rol === 'dueno' && rol !== 'dueno') {
          const n = await DB.prepare("SELECT count(*) n FROM usuarios WHERE tienda_id=? AND rol='dueno' AND activo=1").bind(u.tienda_id).first();
          if (n.n < 2) return err('Debe quedar al menos un dueño.');
        }
        if (!email && x.pass_hash && !pw) {
          // quitarle el correo deja sin forma de entrar con contraseña
          if (!x.pin_hash && !pin) return err('Este perfil necesita correo y contraseña o un PIN.');
        }
        const st = [DB.prepare('UPDATE usuarios SET nombre=?,rol=?,email=?,pass_hash=CASE WHEN ? IS NULL THEN NULL ELSE coalesce(?,pass_hash) END,pin_hash=coalesce(?,pin_hash) WHERE id=?')
          .bind(nombre, rol, email || null, email || null, pw ? await hashPw(pw, x.sal) : null, pin ? await hashPin(pin, x.sal) : null, x.id)];
        if (pw) st.push(DB.prepare('DELETE FROM sesiones WHERE usuario_id=? AND token_hash<>?').bind(x.id, x.id === u.id ? u.token_hash : ''));
        if (email && !x.recup_hash) { const rec = nuevoCodRec(); st.push(DB.prepare('UPDATE usuarios SET recup_hash=? WHERE id=?').bind(await hashRec(rec, x.sal), x.id)); if (x.id === u.id) extra.codigoRecuperacion = rec; }
        await DB.batch(st);
        if (x.id === u.id) Object.assign(u, { nombre, rol, email });
      } else {
        if (!pin && !(email && pw)) return err('Ponle un PIN de 4 números (o correo y contraseña).');
        const sal = hex(rand(16));
        await DB.prepare('INSERT INTO usuarios(id,tienda_id,nombre,rol,email,pass_hash,pin_hash,sal,creado) VALUES(?,?,?,?,?,?,?,?,?)')
          .bind(crypto.randomUUID(), u.tienda_id, nombre, rol, email || null, pw ? await hashPw(pw, sal) : null, pin ? await hashPin(pin, sal) : null, sal, Date.now()).run();
      }
      return J({ ...(await meta(DB, u)), ...extra });
    }

    if (ruta === 'tienda' && m === 'PUT') {
      if (!dueno) return err('Solo el dueño puede cambiar los datos de la tienda.', 403);
      const nombre = str(b.nombre, 80);
      if (!nombre) return err('Escribe el nombre de la tienda.');
      await DB.prepare('UPDATE tiendas SET nombre=?,celular=?,nequi=? WHERE id=?').bind(nombre, str(b.celular, 20), str(b.nequi, 20), u.tienda_id).run();
      return J(await meta(DB, u));
    }

    return err('Ruta no encontrada.', 404);
  } catch (e) {
    return err('Algo falló en el servidor. Intenta de nuevo.', 500);
  }
}
