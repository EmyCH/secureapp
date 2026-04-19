const express   = require('express');
const session   = require('express-session');
const bcrypt    = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const initSqlJs = require('sql.js');
const fs        = require('fs');
const path      = require('path');

const app     = express();
const DB_PATH = path.join(__dirname, 'bitacora.db');
let   DB;

function save() { fs.writeFileSync(DB_PATH, Buffer.from(DB.export())); }

function run(sql, params) { DB.run(sql, params || []); save(); }

function get(sql, params) {
  const res = DB.exec(sql, params || []);
  if (!res[0]) return undefined;
  const { columns, values } = res[0];
  return Object.fromEntries(columns.map((c, i) => [c, values[0][i]]));
}

function all(sql, params) {
  const res = DB.exec(sql, params || []);
  if (!res[0]) return [];
  const { columns, values } = res[0];
  return values.map(row => Object.fromEntries(columns.map((c, i) => [c, row[i]])));
}

function initDb() {
  DB.run(`CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL,
    rol TEXT DEFAULT 'usuario', fecha_registro TEXT DEFAULT (datetime('now','localtime')))`);
  DB.run(`CREATE TABLE IF NOT EXISTS log_acceso_correcto (
    id INTEGER PRIMARY KEY AUTOINCREMENT, usuario_id INTEGER, email TEXT, rol TEXT,
    ip TEXT, user_agent TEXT, session_id TEXT, fecha TEXT DEFAULT (datetime('now','localtime')))`);
  DB.run(`CREATE TABLE IF NOT EXISTS log_acceso_fallido (
    id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, ip TEXT, user_agent TEXT,
    razon TEXT, fecha TEXT DEFAULT (datetime('now','localtime')))`);
  DB.run(`CREATE TABLE IF NOT EXISTS log_cierre_sesion (
    id INTEGER PRIMARY KEY AUTOINCREMENT, usuario_id INTEGER, email TEXT, rol TEXT,
    ip TEXT, session_id TEXT, fecha TEXT DEFAULT (datetime('now','localtime')))`);
  save();
  if (!get("SELECT id FROM usuarios WHERE email='admin@sistema.com'")) {
    const hash = bcrypt.hashSync('admin123', 10);
    run("INSERT INTO usuarios (nombre,email,password,rol) VALUES (?,?,?,?)",
        ['Administrador','admin@sistema.com', hash, 'admin']);
    console.log('Admin creado: admin@sistema.com / admin123');
  }
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SECRET_KEY || 'secureapp-2024-xyz!',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, maxAge: 3 * 60 * 60 * 1000 }
}));

function logOk(req, user, sid) {
  run(`INSERT INTO log_acceso_correcto (usuario_id,email,rol,ip,user_agent,session_id) VALUES (?,?,?,?,?,?)`,
      [user.id, user.email, user.rol, req.ip, req.headers['user-agent']||'', sid]);
}
function logFail(req, email, razon) {
  run(`INSERT INTO log_acceso_fallido (email,ip,user_agent,razon) VALUES (?,?,?,?)`,
      [email, req.ip, req.headers['user-agent']||'', razon]);
}
function logLogout(req, user, sid) {
  run(`INSERT INTO log_cierre_sesion (usuario_id,email,rol,ip,session_id) VALUES (?,?,?,?,?)`,
      [user.id, user.email, user.rol, req.ip, sid]);
}

app.get('/', (_req, res) => res.redirect('/login'));

app.get('/login', (req, res) => res.render('login', { error: null, msg: req.query.msg||null }));

app.post('/login', (req, res) => {
  const { email, password } = req.body;
  const user = get("SELECT * FROM usuarios WHERE email=?", [email?.trim()]);
  if (!user) { logFail(req, email, 'Usuario no encontrado'); return res.render('login', { error:'Credenciales incorrectas', msg:null }); }
  if (!bcrypt.compareSync(password, user.password)) { logFail(req, email, 'Contraseña incorrecta'); return res.render('login', { error:'Credenciales incorrectas', msg:null }); }
  const sid = uuidv4();
  Object.assign(req.session, { userId:user.id, email:user.email, nombre:user.nombre, rol:user.rol, sid });
  logOk(req, user, sid);
  res.redirect(user.rol === 'admin' ? '/admin' : '/usuario');
});

app.get('/register', (_req, res) => res.render('register', { error: null }));

app.post('/register', (req, res) => {
  const { nombre, email, password } = req.body;
  if (!nombre||!email||!password) return res.render('register', { error:'Todos los campos son requeridos' });
  if (get("SELECT id FROM usuarios WHERE email=?", [email.trim()])) return res.render('register', { error:'El correo ya está registrado' });
  run("INSERT INTO usuarios (nombre,email,password,rol) VALUES (?,?,?,'usuario')", [nombre, email.trim(), bcrypt.hashSync(password,10)]);
  res.redirect('/login?msg=Cuenta creada. Inicia sesión.');
});

app.get('/logout', (req, res) => {
  if (req.session.userId) logLogout(req, { id:req.session.userId, email:req.session.email, rol:req.session.rol }, req.session.sid);
  req.session.destroy(() => res.redirect('/login?msg=Sesión cerrada correctamente.'));
});

app.get('/usuario', (req, res) => {
  if (!req.session.userId || req.session.rol==='admin') return res.redirect('/login');
  res.render('usuario', { session: req.session });
});

app.get('/admin', (req, res) => {
  if (req.session.rol !== 'admin') return res.redirect('/login');
  res.render('admin', {
    session:  req.session,
    usuarios: all("SELECT * FROM usuarios ORDER BY fecha_registro DESC"),
    logOk:    all("SELECT * FROM log_acceso_correcto ORDER BY fecha DESC LIMIT 60"),
    logFail:  all("SELECT * FROM log_acceso_fallido ORDER BY fecha DESC LIMIT 60"),
    logOut:   all("SELECT * FROM log_cierre_sesion ORDER BY fecha DESC LIMIT 60")
  });
});

app.get('/api/session-info', (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error:'No autenticado' });
  res.json({ session_id: req.session.sid, email: req.session.email, rol: req.session.rol });
});

initSqlJs().then(SQL => {
  let buf = null;
  try { buf = fs.readFileSync(DB_PATH); } catch(_) {}
  DB = buf ? new SQL.Database(buf) : new SQL.Database();
  initDb();
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => console.log(`Servidor en http://localhost:${PORT}`));
});