-- =====================================================================
-- Traffic Violation Management System - PostgreSQL schema
-- Run:  createdb tvms && psql -d tvms -f database.sql
-- Tested target: PostgreSQL 13+
-- =====================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;   -- bcrypt hashing for the seed admin

-- ---------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------
CREATE TYPE user_role        AS ENUM ('officer', 'clerk', 'admin');
CREATE TYPE violation_status AS ENUM ('Unpaid', 'Paid', 'Contested');
CREATE TYPE payment_method   AS ENUM ('Cash', 'Card', 'UPI', 'Net banking');

-- ---------------------------------------------------------------------
-- Users (officers, clerks, admins)
-- ---------------------------------------------------------------------
CREATE TABLE users (
    id             SERIAL PRIMARY KEY,
    username       VARCHAR(50)  NOT NULL,
    password_hash  TEXT         NOT NULL,
    full_name      VARCHAR(100) NOT NULL DEFAULT '',
    badge_no       VARCHAR(30),
    role           user_role    NOT NULL,
    is_active      BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT users_username_format CHECK (username ~ '^[A-Za-z0-9._-]{3,50}$')
);
CREATE UNIQUE INDEX users_username_uq ON users (lower(username));

-- ---------------------------------------------------------------------
-- Violation types and their default fines
-- ---------------------------------------------------------------------
CREATE TABLE violation_types (
    id            SERIAL PRIMARY KEY,
    name          VARCHAR(80)   NOT NULL UNIQUE,
    default_fine  NUMERIC(10,2) NOT NULL CHECK (default_fine >= 0),
    section_ref   VARCHAR(40),                 -- e.g. law section, optional
    is_active     BOOLEAN       NOT NULL DEFAULT TRUE
);

-- ---------------------------------------------------------------------
-- Vehicles (one row per plate)
-- ---------------------------------------------------------------------
CREATE TABLE vehicles (
    plate        VARCHAR(12) PRIMARY KEY CHECK (plate ~ '^[A-Z0-9-]{4,12}$'),
    vehicle_type VARCHAR(30),                  -- Car, Two-wheeler, Truck ...
    owner_name   VARCHAR(100),
    owner_phone  VARCHAR(20),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Violations (tickets)
-- ---------------------------------------------------------------------
CREATE SEQUENCE ticket_seq START 1001;

CREATE TABLE violations (
    id               BIGSERIAL PRIMARY KEY,
    ticket_no        VARCHAR(20)  NOT NULL UNIQUE DEFAULT ('TV-' || nextval('ticket_seq')),
    plate            VARCHAR(12)  NOT NULL REFERENCES vehicles(plate) ON UPDATE CASCADE,
    driver_name      VARCHAR(100) NOT NULL,
    licence_no       VARCHAR(30)  NOT NULL DEFAULT '',
    violation_type_id INT         NOT NULL REFERENCES violation_types(id),
    fine             NUMERIC(10,2) NOT NULL CHECK (fine >= 0 AND fine <= 1000000),
    occurred_at      TIMESTAMPTZ  NOT NULL CHECK (occurred_at <= now() + interval '5 minutes'),
    due_date         DATE,                      -- filled by trigger (offence + 30 days)
    location         VARCHAR(200) NOT NULL,
    officer_name     VARCHAR(100) NOT NULL DEFAULT '',
    note             VARCHAR(500) NOT NULL DEFAULT '',
    status           violation_status NOT NULL DEFAULT 'Unpaid',
    created_by       INT REFERENCES users(id) ON DELETE SET NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_violations_plate    ON violations (plate);
CREATE INDEX idx_violations_status   ON violations (status);
CREATE INDEX idx_violations_date     ON violations (occurred_at DESC);
CREATE INDEX idx_violations_type     ON violations (violation_type_id);
CREATE INDEX idx_violations_location ON violations (lower(location));

-- ---------------------------------------------------------------------
-- Payments (a ticket is paid once)
-- ---------------------------------------------------------------------
CREATE TABLE payments (
    id            BIGSERIAL PRIMARY KEY,
    violation_id  BIGINT         NOT NULL UNIQUE REFERENCES violations(id) ON DELETE RESTRICT,
    amount        NUMERIC(10,2)  NOT NULL CHECK (amount > 0),
    method        payment_method NOT NULL,
    reference_no  VARCHAR(60),                 -- receipt, UPI or card reference
    received_by   INT REFERENCES users(id) ON DELETE SET NULL,
    paid_at       TIMESTAMPTZ    NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Audit trail of status changes
-- ---------------------------------------------------------------------
CREATE TABLE violation_audit (
    id            BIGSERIAL PRIMARY KEY,
    violation_id  BIGINT NOT NULL REFERENCES violations(id) ON DELETE CASCADE,
    changed_by    INT REFERENCES users(id) ON DELETE SET NULL,
    old_status    violation_status,
    new_status    violation_status NOT NULL,
    changed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_audit_violation ON violation_audit (violation_id);

-- ---------------------------------------------------------------------
-- Triggers
-- ---------------------------------------------------------------------

-- Default due date: 30 days after the offence.
CREATE FUNCTION trg_set_due_date() RETURNS trigger AS $$
BEGIN
    IF NEW.due_date IS NULL THEN
        NEW.due_date := (NEW.occurred_at + interval '30 days')::date;
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER violations_due_date
    BEFORE INSERT ON violations
    FOR EACH ROW EXECUTE FUNCTION trg_set_due_date();

-- Keep updated_at fresh and enforce allowed status moves:
--   Unpaid -> Paid | Contested,  Contested -> Paid | Unpaid,  Paid is final.
CREATE FUNCTION trg_violation_update() RETURNS trigger AS $$
BEGIN
    NEW.updated_at := now();
    IF NEW.status <> OLD.status THEN
        IF OLD.status = 'Paid' THEN
            RAISE EXCEPTION 'A Paid ticket cannot change status';
        END IF;
        IF OLD.status = 'Unpaid' AND NEW.status NOT IN ('Paid', 'Contested') THEN
            RAISE EXCEPTION 'Invalid status change % -> %', OLD.status, NEW.status;
        END IF;
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER violations_before_update
    BEFORE UPDATE ON violations
    FOR EACH ROW EXECUTE FUNCTION trg_violation_update();

-- Log every status change. The API can run  SET LOCAL app.user_id = '<id>';
-- inside its transaction so the audit row records who did it.
CREATE FUNCTION trg_violation_audit() RETURNS trigger AS $$
BEGIN
    IF NEW.status <> OLD.status THEN
        INSERT INTO violation_audit (violation_id, changed_by, old_status, new_status)
        VALUES (NEW.id, NULLIF(current_setting('app.user_id', true), '')::int, OLD.status, NEW.status);
    END IF;
    RETURN NULL;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER violations_after_update
    AFTER UPDATE OF status ON violations
    FOR EACH ROW EXECUTE FUNCTION trg_violation_audit();

-- A payment must match the fine, and marks the ticket Paid.
CREATE FUNCTION trg_payment_insert() RETURNS trigger AS $$
DECLARE v violations%ROWTYPE;
BEGIN
    SELECT * INTO v FROM violations WHERE id = NEW.violation_id FOR UPDATE;
    IF v.status = 'Paid' THEN
        RAISE EXCEPTION 'Ticket % is already paid', v.ticket_no;
    END IF;
    IF NEW.amount <> v.fine THEN
        RAISE EXCEPTION 'Payment of % does not match the fine of %', NEW.amount, v.fine;
    END IF;
    UPDATE violations SET status = 'Paid' WHERE id = NEW.violation_id;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE TRIGGER payments_before_insert
    BEFORE INSERT ON payments
    FOR EACH ROW EXECUTE FUNCTION trg_payment_insert();

-- ---------------------------------------------------------------------
-- Views (these back the Dashboard and Vehicles tabs)
-- ---------------------------------------------------------------------
CREATE VIEW v_violations AS
SELECT v.id, v.ticket_no, v.plate, v.driver_name, v.licence_no,
       t.name AS violation_type, v.fine, v.occurred_at, v.due_date,
       v.location, v.officer_name, v.note, v.status,
       (v.status = 'Unpaid' AND v.due_date < current_date) AS is_overdue
FROM violations v
JOIN violation_types t ON t.id = v.violation_type_id;

CREATE VIEW v_dashboard_stats AS
SELECT COUNT(*)                                              AS total,
       COUNT(*) FILTER (WHERE status = 'Unpaid')             AS unpaid,
       COUNT(*) FILTER (WHERE status = 'Paid')               AS paid,
       COUNT(*) FILTER (WHERE status = 'Contested')          AS contested,
       COALESCE(SUM(fine) FILTER (WHERE status = 'Unpaid'), 0) AS unpaid_amount,
       COALESCE(SUM(fine) FILTER (WHERE status = 'Paid'), 0)   AS paid_amount
FROM violations;

CREATE VIEW v_violations_by_type AS
SELECT t.name AS violation_type, COUNT(v.id) AS total
FROM violation_types t
LEFT JOIN violations v ON v.violation_type_id = t.id
GROUP BY t.name
HAVING COUNT(v.id) > 0
ORDER BY total DESC;

CREATE VIEW v_vehicle_summary AS
SELECT plate,
       (ARRAY_AGG(driver_name ORDER BY occurred_at DESC))[1] AS driver_name,
       COUNT(*)                                              AS violations,
       SUM(fine)                                             AS total_fines,
       COALESCE(SUM(fine) FILTER (WHERE status <> 'Paid'), 0) AS outstanding,
       COUNT(*) >= 3                                         AS repeat_offender
FROM violations
GROUP BY plate
ORDER BY violations DESC, outstanding DESC;

-- ---------------------------------------------------------------------
-- Seed data
-- ---------------------------------------------------------------------
INSERT INTO violation_types (name, default_fine) VALUES
    ('Over-speeding',               1000),
    ('Red light jumping',           1500),
    ('No helmet',                    500),
    ('No seat belt',                1000),
    ('Wrong-side driving',          1000),
    ('Illegal parking',              500),
    ('Using mobile while driving',  1000),
    ('Driving without licence',     5000),
    ('Drunk driving',              10000),
    ('No insurance',                2000);

-- Default admin. CHANGE THIS PASSWORD immediately after the first login.
INSERT INTO users (username, password_hash, full_name, role)
VALUES ('admin', crypt('ChangeMe#2026', gen_salt('bf', 12)), 'System Administrator', 'admin');

INSERT INTO vehicles (plate, vehicle_type, owner_name) VALUES
    ('KA01AB1234', 'Car',         'Ravi Kumar'),
    ('KA05MN9087', 'Two-wheeler', 'Anita Rao'),
    ('KA03CD4521', 'Car',         'Imran Sheikh'),
    ('KA02XY7788', 'Car',         'Priya Nair'),
    ('KA09ZZ1010', 'SUV',         'Suresh Babu');

-- Sample tickets (remove in production)
INSERT INTO violations (plate, driver_name, violation_type_id, fine, occurred_at, location, officer_name, status)
SELECT s.plate, s.driver, t.id, t.default_fine, now() - (s.days || ' days')::interval,
       s.loc, 'Badge 4001', s.status::violation_status
FROM (VALUES
    ('KA01AB1234', 'Ravi Kumar',   'Over-speeding',              'Outer Ring Road',      'Unpaid',    2),
    ('KA05MN9087', 'Anita Rao',    'No helmet',                  'MG Road',              'Unpaid',    6),
    ('KA03CD4521', 'Imran Sheikh', 'Red light jumping',          'Silk Board Junction',  'Unpaid',    9),
    ('KA01AB1234', 'Ravi Kumar',   'Illegal parking',            'Brigade Road',         'Unpaid',   15),
    ('KA02XY7788', 'Priya Nair',   'Using mobile while driving', 'Indiranagar 100ft Rd', 'Contested',20),
    ('KA09ZZ1010', 'Suresh Babu',  'No seat belt',               'Hebbal Flyover',       'Unpaid',   27),
    ('KA01AB1234', 'Ravi Kumar',   'Wrong-side driving',         'Koramangala 80ft Rd',  'Unpaid',   33)
) AS s(plate, driver, vtype, loc, status, days)
JOIN violation_types t ON t.name = s.vtype;

-- Record two payments through the payments table so status and audit stay in sync.
INSERT INTO payments (violation_id, amount, method, reference_no)
SELECT id, fine, 'UPI', 'SEED-' || ticket_no
FROM violations WHERE plate IN ('KA05MN9087', 'KA09ZZ1010');

COMMIT;

-- =====================================================================
-- Useful queries
-- =====================================================================

-- Search tickets (plate, driver, location or ticket number)
-- SELECT * FROM v_violations
-- WHERE plate ILIKE '%ka01%' OR driver_name ILIKE '%ravi%'
--    OR location ILIKE '%road%' OR ticket_no = 'TV-1001'
-- ORDER BY occurred_at DESC LIMIT 50;

-- Overdue unpaid fines
-- SELECT ticket_no, plate, fine, due_date, current_date - due_date AS days_overdue
-- FROM v_violations WHERE is_overdue ORDER BY days_overdue DESC;

-- Revenue by month
-- SELECT date_trunc('month', paid_at) AS month, SUM(amount) AS collected, COUNT(*) AS tickets
-- FROM payments GROUP BY 1 ORDER BY 1 DESC;

-- Worst locations
-- SELECT location, COUNT(*) AS violations FROM violations
-- GROUP BY location ORDER BY violations DESC LIMIT 10;

-- Violations per officer
-- SELECT officer_name, COUNT(*) AS tickets, SUM(fine) AS total_fines
-- FROM violations GROUP BY officer_name ORDER BY tickets DESC;

-- Status history of one ticket
-- SELECT a.changed_at, a.old_status, a.new_status, u.username
-- FROM violation_audit a
-- JOIN violations v ON v.id = a.violation_id
-- LEFT JOIN users u ON u.id = a.changed_by
-- WHERE v.ticket_no = 'TV-1001' ORDER BY a.changed_at;

-- Pay a ticket (inside the API: SET LOCAL app.user_id = '1'; first)
-- INSERT INTO payments (violation_id, amount, method, reference_no, received_by)
-- SELECT id, fine, 'Cash', 'RCPT-0001', 1 FROM violations WHERE ticket_no = 'TV-1001';
