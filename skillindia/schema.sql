CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS trainees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL UNIQUE,
  photo_key TEXT,
  roll_no TEXT NOT NULL,
  student_name TEXT NOT NULL,
  father_name TEXT,
  dob TEXT,
  trade_code TEXT,
  trade_name TEXT,
  admission_year TEXT,
  iti_code TEXT,
  iti_name TEXT,
  shift TEXT,
  unit_name TEXT,
  exam_center_address TEXT,
  workshop_name TEXT,
  total_max_marks TEXT,
  total_marks_secured TEXT,
  total_marks TEXT,
  result_date TEXT,
  result_status TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_trainees_roll ON trainees(roll_no);
CREATE TABLE IF NOT EXISTS trainee_marks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  trainee_id INTEGER NOT NULL,
  serial_no TEXT,
  year_label TEXT,
  subject_name TEXT,
  max_marks TEXT,
  marks_secured TEXT,
  max_marks_other TEXT,
  FOREIGN KEY(trainee_id) REFERENCES trainees(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  FOREIGN KEY(admin_id) REFERENCES admins(id) ON DELETE CASCADE
);
