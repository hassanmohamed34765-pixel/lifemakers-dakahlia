-- Life Makers Dakahlia — PostgreSQL schema

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  full_name VARCHAR(150) NOT NULL,
  phone VARCHAR(20) NOT NULL UNIQUE,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash VARCHAR(100) NOT NULL,
  photo_path VARCHAR(400) NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admins (
  id SERIAL PRIMARY KEY,
  full_name VARCHAR(150) NOT NULL,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash VARCHAR(100) NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS main_files (
  id SERIAL PRIMARY KEY,
  name VARCHAR(120) NOT NULL UNIQUE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS campaigns (
  id SERIAL PRIMARY KEY,
  name VARCHAR(120) NOT NULL UNIQUE,
  is_active BOOLEAN NOT NULL DEFAULT TRUE
);

-- current choice + change requests
CREATE TABLE IF NOT EXISTS volunteer_registrations (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  main_file_id INT NOT NULL REFERENCES main_files(id),
  campaign_id INT NOT NULL REFERENCES campaigns(id),
  status VARCHAR(10) NOT NULL CHECK (status IN ('current', 'pending', 'rejected', 'replaced')),
  reviewed_by INT NULL REFERENCES admins(id),
  reviewed_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS ux_reg_current
  ON volunteer_registrations (user_id)
  WHERE status = 'current';

CREATE UNIQUE INDEX IF NOT EXISTS ux_reg_pending
  ON volunteer_registrations (user_id)
  WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS volunteer_activities (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  main_file_id INT NOT NULL REFERENCES main_files(id),
  campaign_id INT NOT NULL REFERENCES campaigns(id),
  activity_date DATE NOT NULL,
  start_time TIME(0) NOT NULL,
  end_time TIME(0) NOT NULL,
  hours NUMERIC(5, 2) GENERATED ALWAYS AS (
    ROUND(
      (
        (
          EXTRACT(EPOCH FROM (end_time - start_time)) / 60.0
          + CASE WHEN end_time < start_time THEN 1440.0 ELSE 0.0 END
        ) / 60.0
      )::NUMERIC,
      2
    )
  ) STORED,
  activity_type VARCHAR(100) NOT NULL,
  description VARCHAR(2000) NOT NULL,
  location VARCHAR(250) NOT NULL,
  notes VARCHAR(1000) NULL,
  status VARCHAR(10) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (start_time <> end_time)
);

CREATE INDEX IF NOT EXISTS ix_act_user
  ON volunteer_activities (user_id, activity_date DESC);

CREATE INDEX IF NOT EXISTS ix_act_status
  ON volunteer_activities (status, activity_date);

CREATE TABLE IF NOT EXISTS activity_images (
  id SERIAL PRIMARY KEY,
  activity_id INT NOT NULL REFERENCES volunteer_activities(id) ON DELETE CASCADE,
  file_path VARCHAR(400) NOT NULL,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS activity_approvals (
  id SERIAL PRIMARY KEY,
  activity_id INT NOT NULL REFERENCES volunteer_activities(id),
  admin_id INT NOT NULL REFERENCES admins(id),
  decision VARCHAR(10) NOT NULL CHECK (decision IN ('approved', 'rejected')),
  reason VARCHAR(500) NULL,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (decision = 'approved' OR reason IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS password_reset_otps (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  code_hash VARCHAR(100) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts SMALLINT NOT NULL DEFAULT 0,
  used_at TIMESTAMPTZ NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifications (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id),
  title VARCHAR(150) NOT NULL,
  body VARCHAR(600) NOT NULL,
  is_read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
