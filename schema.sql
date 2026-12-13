-- Base de datos de Mi Tienda (Cloudflare D1)
-- Pegar todo esto en la consola de la base de datos "tiendas" y ejecutar.

CREATE TABLE IF NOT EXISTS tiendas (
  id TEXT PRIMARY KEY,
  nombre TEXT NOT NULL,
  codigo TEXT NOT NULL UNIQUE,
  celular TEXT NOT NULL DEFAULT '',
  nequi TEXT NOT NULL DEFAULT '',
  creada INTEGER NOT NULL,
  prueba_hasta INTEGER,
  pagado_hasta INTEGER,
  terminos INTEGER
);

CREATE TABLE IF NOT EXISTS usuarios (
  id TEXT PRIMARY KEY,
  tienda_id TEXT NOT NULL REFERENCES tiendas(id),
  nombre TEXT NOT NULL,
  rol TEXT NOT NULL CHECK (rol IN ('dueno', 'empleado')),
  email TEXT,
  pass_hash TEXT,
  pin_hash TEXT,
  recup_hash TEXT,
  sal TEXT NOT NULL,
  fallos INTEGER NOT NULL DEFAULT 0,
  bloqueado_hasta INTEGER NOT NULL DEFAULT 0,
  activo INTEGER NOT NULL DEFAULT 1,
  creado INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS usuarios_email ON usuarios(email) WHERE email IS NOT NULL;
CREATE INDEX IF NOT EXISTS usuarios_tienda ON usuarios(tienda_id);

CREATE TABLE IF NOT EXISTS sesiones (
  token_hash TEXT PRIMARY KEY,
  usuario_id TEXT NOT NULL,
  tienda_id TEXT NOT NULL,
  expira INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS registros (
  tienda_id TEXT NOT NULL,
  tipo TEXT NOT NULL,
  id TEXT NOT NULL,
  datos TEXT NOT NULL,
  actualizado INTEGER NOT NULL,
  borrado INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (tienda_id, tipo, id)
);
CREATE INDEX IF NOT EXISTS registros_sync ON registros(tienda_id, actualizado);
