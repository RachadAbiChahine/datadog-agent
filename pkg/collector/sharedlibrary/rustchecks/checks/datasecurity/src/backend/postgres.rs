// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//! Postgres scan engine.

use anyhow::{Context, Result, bail};
use postgres::config::SslMode as PgSslMode;
use postgres::types::{FromSql, Type};
use postgres::{Client, Config, NoTls, Row, Statement};

use crate::backend::{ScanData, ScanEngine, ScannedColumn};
use crate::config::{SslMode, SubTask};

mod error;
mod text;
mod tls;

use error::PostgresError;
use text::TextCell;

const DEFAULT_PORT: u16 = 5432;

pub struct PostgresEngine;
pub const ENGINE: PostgresEngine = PostgresEngine;

impl ScanEngine for PostgresEngine {
    fn name(&self) -> &'static str {
        "postgres"
    }

    fn fetch_data(&self, sub_task: &SubTask, warnings: &mut Vec<String>) -> Result<ScanData> {
        // WARNING: do not modify the `prepare`/`query` calls nor share the connection
        // unless you know what you are doing.
        //
        // We get a "free" security layer from two properties held together:
        //   - a single connection per query, forced read-only via
        //     `default_transaction_read_only=on` (a shared connection could have
        //     that flipped off before a write query runs);
        //   - a single statement via `prepare`/`query`, which rejects
        //     multi-statement input and so blocks piggy-backed writes.
        // Weakening either one removes the guarantee that scanning stays read-only.
        //
        // Read-only only blocks writes to the database. A privileged role can still
        // run server programs (`COPY ... TO PROGRAM`), read or write server files,
        // signal other sessions, or run maintenance commands (`CHECKPOINT`, `VACUUM`,
        // `REINDEX`), so `check_role_privileges` warns about such roles.
        let mut client = connect(sub_task)?;
        warnings.extend(check_role_privileges(&mut client));
        let stmt = client
            .prepare(sub_task.query.as_str())
            .map_err(PostgresError::from)
            .context("preparing postgres query")?;

        let rows = client
            .query(&stmt, &[])
            .map_err(PostgresError::from)
            .context("running postgres query")?;

        Ok(rows_to_scan_data(&stmt, &rows))
    }
}

/// Opens a postgres connection for the sub task using its connection settings.
fn connect(sub_task: &SubTask) -> Result<Client> {
    let conn = &sub_task.connection;
    if conn.host.is_empty() {
        bail!("postgres connection host is required");
    }
    let timeout = sub_task.timeout;

    let mut config = Config::new();
    config
        .port(conn.port.unwrap_or(DEFAULT_PORT))
        .dbname(&conn.dbname)
        .user(&conn.username)
        .password(&conn.password)
        .application_name(&conn.application_name)
        .connect_timeout(timeout)
        .ssl_mode(pg_ssl_mode(conn.ssl))
        .options(&format!(
            "-c statement_timeout={} -c default_transaction_read_only=on",
            timeout.as_millis()
        ));
    // A host starting with `/` is a Unix socket directory, otherwise a TCP host.
    if conn.host.starts_with('/') {
        config.host_path(&conn.host);
    } else {
        config.host(&conn.host);
    }

    match tls::connector(conn)? {
        Some(tls) => config.connect(tls),
        None => config.connect(NoTls),
    }
    .map_err(PostgresError::from)
    .context("connecting to postgres")
}

/// Finds the connected role, whether it is a superuser, and which of the
/// predefined roles in [`ESCAPING_ROLES`] it can use. A superuser can use every
/// role. Roles that the server lacks (older versions) are skipped.
///
/// A role can use another when it inherits its privileges or may `SET ROLE` to it.
/// PostgreSQL 16 made both grant options, so a member can have neither; before 16,
/// every member may `SET ROLE` (and `SET` is not a known privilege type).
const ROLE_PRIVILEGES_QUERY: &str = "\
SELECT r.rolname::text, \
       r.rolsuper, \
       ARRAY(SELECT p.rolname::text \
               FROM pg_catalog.pg_roles p \
              WHERE p.rolname = ANY($1::text[]) \
                AND pg_catalog.pg_has_role(r.oid, p.oid, \
                      CASE WHEN pg_catalog.current_setting('server_version_num')::int >= 160000 \
                           THEN 'USAGE, SET' ELSE 'MEMBER' END) \
              ORDER BY p.rolname) \
  FROM pg_catalog.pg_roles r \
 WHERE r.rolname = current_user";

/// Predefined roles whose privileges `default_transaction_read_only` does not
/// restrict.
const ESCAPING_ROLES: &[&str] = &[
    "pg_checkpoint",
    "pg_execute_server_program",
    "pg_maintain",
    "pg_read_server_files",
    "pg_signal_autovacuum_worker",
    "pg_signal_backend",
    "pg_write_server_files",
];

/// Returns a warning when the connected role is privileged enough to act outside
/// the read-only transaction. It never fails the scan: a failed check is itself
/// reported as a warning.
fn check_role_privileges(client: &mut Client) -> Option<String> {
    let privileges = client
        .query_opt(ROLE_PRIVILEGES_QUERY, &[&ESCAPING_ROLES])
        .and_then(|row| {
            row.map(|row| -> Result<_, postgres::Error> {
                Ok((
                    row.try_get::<_, String>(0)?,
                    row.try_get::<_, bool>(1)?,
                    row.try_get::<_, Vec<String>>(2)?,
                ))
            })
            .transpose()
        });
    match privileges {
        Ok(Some((rolname, superuser, roles))) => {
            role_privileges_warning(&rolname, superuser, &roles)
        }
        Ok(None) => None,
        Err(err) => Some(format!(
            "could not check the privileges of the postgres role: {}",
            PostgresError::from(err)
        )),
    }
}

/// Builds the warning for a role that is a superuser or a member of `roles`.
fn role_privileges_warning(rolname: &str, superuser: bool, roles: &[String]) -> Option<String> {
    let risk = if superuser {
        "is a superuser: read-only mode does not stop its queries from running server programs, \
         reading or writing server files, signaling other sessions, or running maintenance \
         commands"
            .to_string()
    } else if !roles.is_empty() {
        format!(
            "is a member of {}: read-only mode does not limit what these roles allow",
            roles.join(", ")
        )
    } else {
        return None;
    };
    Some(format!(
        "postgres role {rolname:?} {risk}; scan with a role that can only read the scanned tables"
    ))
}

fn pg_ssl_mode(mode: SslMode) -> PgSslMode {
    match mode {
        SslMode::Disable => PgSslMode::Disable,
        // rust-postgres has no `allow` (plaintext first): `prefer` succeeds
        // wherever `allow` would and encrypts when the server offers TLS.
        SslMode::Allow | SslMode::Prefer => PgSslMode::Prefer,
        SslMode::Require | SslMode::VerifyCa | SslMode::VerifyFull => PgSslMode::Require,
    }
}

/// Turns query rows into scanned columns plus one `ScanRow` per result row.
/// Empty results still report column metadata from `stmt`.
fn rows_to_scan_data(stmt: &Statement, rows: &[Row]) -> ScanData {
    let (indices, scanned_columns) = columns_from_stmt(stmt);
    let rows = rows
        .iter()
        .map(|row| indices.iter().map(|&i| cell(row, i)).collect())
        .collect();
    ScanData {
        scanned_columns,
        rows,
    }
}

fn columns_from_stmt(stmt: &Statement) -> (Vec<usize>, Vec<ScannedColumn>) {
    let mut indices = Vec::new();
    let mut scanned_columns = Vec::new();
    for (i, column) in stmt.columns().iter().enumerate() {
        if !is_supported_type(column.type_()) {
            continue;
        }
        indices.push(i);
        scanned_columns.push(ScannedColumn {
            name: column.name().to_string(),
            data_type: column.type_().name().to_string(),
        });
    }
    (indices, scanned_columns)
}

/// Postgres types the scanner can read, i.e. those [`TextCell`] converts to text.
fn is_supported_type(ty: &Type) -> bool {
    TextCell::accepts(ty)
}

/// Reads a cell as text (`None` when the value is NULL).
fn cell(row: &Row, index: usize) -> Option<String> {
    row.try_get::<_, Option<TextCell>>(index)
        .ok()
        .flatten()
        .map(|cell| cell.0)
}

// TODO(dsec-266): add tests for the postgres engine.

#[cfg(test)]
mod tests {
    use super::role_privileges_warning;

    fn roles(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn warns_about_a_superuser() {
        // A superuser is a member of every role: the warning names superuser only.
        assert_eq!(
            role_privileges_warning(
                "postgres",
                true,
                &roles(&["pg_execute_server_program", "pg_signal_backend"])
            )
            .as_deref(),
            Some(
                "postgres role \"postgres\" is a superuser: read-only mode does not stop its \
                 queries from running server programs, reading or writing server files, \
                 signaling other sessions, or running maintenance commands; scan with a role \
                 that can only read the scanned tables"
            )
        );
    }

    #[test]
    fn warns_about_a_member_of_privileged_roles() {
        assert_eq!(
            role_privileges_warning(
                "scanner",
                false,
                &roles(&["pg_read_server_files", "pg_signal_backend"])
            )
            .as_deref(),
            Some(
                "postgres role \"scanner\" is a member of pg_read_server_files, pg_signal_backend: \
                 read-only mode does not limit what these roles allow; scan with a role that can \
                 only read the scanned tables"
            )
        );
    }

    #[test]
    fn does_not_warn_about_an_unprivileged_role() {
        assert_eq!(role_privileges_warning("datadog", false, &[]), None);
    }
}
