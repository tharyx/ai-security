-- FAKE Oracle-style data dictionary for chapter 15, loaded into sqlite3.
-- Table and column names mimic the real DBA_* views so the queries feel familiar.
-- Every user, role, profile and date here is invented. Password verifiers are added
-- at runtime by fake_dictionary.py (no hash-shaped literals in this file).

CREATE TABLE DBA_USERS (
    USERNAME            TEXT PRIMARY KEY,
    ACCOUNT_STATUS      TEXT NOT NULL,   -- OPEN, LOCKED, EXPIRED, EXPIRED & LOCKED
    PROFILE             TEXT NOT NULL,
    AUTHENTICATION_TYPE TEXT NOT NULL,   -- PASSWORD, EXTERNAL, GLOBAL
    ORACLE_MAINTAINED   TEXT NOT NULL,   -- Y = created by Oracle scripts
    CREATED             TEXT NOT NULL,   -- ISO date
    LAST_LOGIN          TEXT             -- ISO date, NULL = never
);

CREATE TABLE DBA_ROLES (ROLE TEXT PRIMARY KEY);

CREATE TABLE DBA_ROLE_PRIVS (
    GRANTEE      TEXT NOT NULL,          -- a user OR a role
    GRANTED_ROLE TEXT NOT NULL,
    ADMIN_OPTION TEXT NOT NULL DEFAULT 'NO',
    DEFAULT_ROLE TEXT NOT NULL DEFAULT 'YES'
);

CREATE TABLE DBA_SYS_PRIVS (
    GRANTEE      TEXT NOT NULL,
    PRIVILEGE    TEXT NOT NULL,
    ADMIN_OPTION TEXT NOT NULL DEFAULT 'NO'
);

CREATE TABLE DBA_TAB_PRIVS (
    GRANTEE    TEXT NOT NULL,
    OWNER      TEXT NOT NULL,
    TABLE_NAME TEXT NOT NULL,            -- also packages, as in the real view
    GRANTOR    TEXT NOT NULL,
    PRIVILEGE  TEXT NOT NULL,
    GRANTABLE  TEXT NOT NULL DEFAULT 'NO',
    TYPE       TEXT NOT NULL             -- TABLE, VIEW, PACKAGE
);

CREATE TABLE DBA_PROFILES (
    PROFILE       TEXT NOT NULL,
    RESOURCE_NAME TEXT NOT NULL,
    RESOURCE_TYPE TEXT NOT NULL,         -- PASSWORD or KERNEL
    "LIMIT"       TEXT NOT NULL
);

-- Stand-in for the verifier column of SYS.USER$. Filled by fake_dictionary.py.
CREATE TABLE FAKE_PASSWORD_VERIFIERS (
    USERNAME TEXT PRIMARY KEY,
    VERIFIER TEXT NOT NULL
);

INSERT INTO DBA_USERS VALUES
 ('SYS',         'OPEN',             'DEFAULT',        'PASSWORD', 'Y', '2023-03-01', '2026-11-28'),
 ('SYSTEM',      'OPEN',             'DEFAULT',        'PASSWORD', 'Y', '2023-03-01', '2026-11-25'),
 ('DBSNMP',      'OPEN',             'DEFAULT',        'PASSWORD', 'Y', '2023-03-01', '2026-11-30'),
 ('OUTLN',       'EXPIRED & LOCKED', 'DEFAULT',        'PASSWORD', 'Y', '2023-03-01', NULL),
 ('SCOTT',       'OPEN',             'DEFAULT',        'PASSWORD', 'N', '2023-04-10', '2025-01-10'),
 ('APP_OWNER',   'OPEN',             'APP_PROFILE',    'PASSWORD', 'N', '2023-05-02', '2026-11-29'),
 ('APP_USER',    'OPEN',             'APP_PROFILE',    'PASSWORD', 'N', '2023-05-02', '2026-11-30'),
 ('RPT_USER',    'OPEN',             'SECURE_PROFILE', 'PASSWORD', 'N', '2024-02-14', '2026-11-27'),
 ('JDOE',        'OPEN',             'SECURE_PROFILE', 'PASSWORD', 'N', '2023-06-01', '2026-11-30'),
 ('ASMITH',      'OPEN',             'SECURE_PROFILE', 'PASSWORD', 'N', '2025-06-01', NULL),
 ('OLD_ETL',     'LOCKED',           'DEFAULT',        'PASSWORD', 'N', '2023-07-15', '2024-03-02'),
 ('MONITOR_SVC', 'OPEN',             'SECURE_PROFILE', 'EXTERNAL', 'N', '2024-09-09', '2026-11-30');

INSERT INTO DBA_ROLES VALUES
 ('DBA'), ('CONNECT'), ('RESOURCE'), ('APP_RW'), ('REPORTING'), ('ANALYTICS_ADMIN'), ('OEM_MONITOR');

INSERT INTO DBA_ROLE_PRIVS (GRANTEE, GRANTED_ROLE, ADMIN_OPTION) VALUES
 ('SYS',            'DBA',             'YES'),
 ('SYSTEM',         'DBA',             'NO'),
 ('JDOE',           'DBA',             'NO'),
 ('APP_OWNER',      'DBA',             'NO'),
 ('APP_USER',       'APP_RW',          'NO'),
 ('RPT_USER',       'REPORTING',       'NO'),
 ('REPORTING',      'ANALYTICS_ADMIN', 'NO'),
 ('ANALYTICS_ADMIN','DBA',             'NO'),
 ('DBSNMP',         'OEM_MONITOR',     'NO'),
 ('SCOTT',          'CONNECT',         'NO'),
 ('SCOTT',          'RESOURCE',        'NO'),
 ('ASMITH',         'CONNECT',         'NO'),
 ('MONITOR_SVC',    'CONNECT',         'NO');

INSERT INTO DBA_SYS_PRIVS (GRANTEE, PRIVILEGE, ADMIN_OPTION) VALUES
 ('DBA',        'SELECT ANY TABLE',     'YES'),
 ('DBA',        'DROP ANY TABLE',       'YES'),
 ('CONNECT',    'CREATE SESSION',       'NO'),
 ('APP_RW',     'CREATE SESSION',       'NO'),
 ('APP_OWNER',  'CREATE TABLE',         'NO'),
 ('RPT_USER',   'SELECT ANY TABLE',     'NO'),
 ('OLD_ETL',    'DROP ANY TABLE',       'NO'),
 ('SCOTT',      'UNLIMITED TABLESPACE', 'NO'),
 ('JDOE',       'CREATE SESSION',       'NO'),
 ('ASMITH',     'EXECUTE ANY PROCEDURE','NO');

INSERT INTO DBA_TAB_PRIVS (GRANTEE, OWNER, TABLE_NAME, GRANTOR, PRIVILEGE, TYPE) VALUES
 ('PUBLIC',    'SYS',       'UTL_FILE',    'SYS',       'EXECUTE', 'PACKAGE'),
 ('PUBLIC',    'SYS',       'UTL_HTTP',    'SYS',       'EXECUTE', 'PACKAGE'),
 ('PUBLIC',    'SYS',       'DBMS_OUTPUT', 'SYS',       'EXECUTE', 'PACKAGE'),
 ('PUBLIC',    'SYS',       'DBMS_LOB',    'SYS',       'EXECUTE', 'PACKAGE'),
 ('APP_RW',    'APP_OWNER', 'CUSTOMERS',   'APP_OWNER', 'SELECT',  'TABLE'),
 ('APP_RW',    'APP_OWNER', 'CUSTOMERS',   'APP_OWNER', 'INSERT',  'TABLE'),
 ('APP_RW',    'APP_OWNER', 'ORDERS',      'APP_OWNER', 'SELECT',  'TABLE'),
 ('REPORTING', 'APP_OWNER', 'ORDERS_V',    'APP_OWNER', 'SELECT',  'VIEW');

INSERT INTO DBA_PROFILES VALUES
 ('DEFAULT',        'FAILED_LOGIN_ATTEMPTS',    'PASSWORD', '10'),
 ('DEFAULT',        'PASSWORD_LIFE_TIME',       'PASSWORD', '180'),
 ('DEFAULT',        'PASSWORD_VERIFY_FUNCTION', 'PASSWORD', 'NULL'),
 ('APP_PROFILE',    'FAILED_LOGIN_ATTEMPTS',    'PASSWORD', 'UNLIMITED'),
 ('APP_PROFILE',    'PASSWORD_LIFE_TIME',       'PASSWORD', 'UNLIMITED'),
 ('APP_PROFILE',    'PASSWORD_VERIFY_FUNCTION', 'PASSWORD', 'NULL'),
 ('SECURE_PROFILE', 'FAILED_LOGIN_ATTEMPTS',    'PASSWORD', '5'),
 ('SECURE_PROFILE', 'PASSWORD_LIFE_TIME',       'PASSWORD', '90'),
 ('SECURE_PROFILE', 'PASSWORD_VERIFY_FUNCTION', 'PASSWORD', 'ORA12C_STRONG_VERIFY_FUNCTION');
