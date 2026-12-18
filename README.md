# Traffic Violation Management System

Folder layout
- frontend.html          Standalone frontend (works alone, saves data in the browser)
- backend/               Node.js + Express + SQLite REST API (serves public/index.html too)
- database/database.sql  PostgreSQL schema, seed data, views (for a PostgreSQL version of the backend)

Run the backend
  cd backend
  npm install
  JWT_SECRET=a-long-random-string ADMIN_PASSWORD=choose-one npm start
  API at http://localhost:4000

Notes
- The backend uses SQLite and creates its own tables. database.sql is separate and needs PostgreSQL.
- The frontend does not yet call the API or have a login screen; it still uses browser storage.
- Change all default passwords and set NODE_ENV=production behind HTTPS before real use.
