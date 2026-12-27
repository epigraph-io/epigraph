//! Make the lock step of an attach fail, before its row is written.
//!
//! The triggers of the attached tables lock the claim through one of three
//! functions (migrations 114, 479 and 484).

use sqlx::PgPool;

const LOCKS: [&str; 3] = [
    "epigraph_lock_public_claim_for_attach",
    "epigraph_lock_writable_claim_for_attach",
    "epigraph_lock_operator_claim_for_attach",
];

/// The three lock functions as the migrations left them.
pub struct LockStep(Vec<String>);

impl LockStep {
    pub async fn read(pool: &PgPool) -> Self {
        let mut definitions = Vec::new();
        for name in LOCKS {
            definitions.push(
                sqlx::query_scalar("SELECT pg_get_functiondef(to_regprocedure($1))")
                    .bind(format!("public.{name}(uuid)"))
                    .fetch_one(pool)
                    .await
                    .expect("a lock function"),
            );
        }
        Self(definitions)
    }

    /// Every later lock step ends as `sqlstate` / `message`.
    pub async fn fail(&self, pool: &PgPool, sqlstate: &str, message: &str) {
        for name in LOCKS {
            sqlx::raw_sql(&format!(
                "CREATE OR REPLACE FUNCTION public.{name}(p_claim uuid) \
                 RETURNS TABLE (o_owner uuid, o_vis character varying(16)) \
                 LANGUAGE plpgsql VOLATILE SECURITY DEFINER \
                 SET search_path = pg_catalog, pg_temp AS \
                 $$ BEGIN RAISE EXCEPTION USING ERRCODE = '{sqlstate}', \
                    MESSAGE = '{message}'; END $$"
            ))
            .execute(pool)
            .await
            .expect("a lock step that fails");
        }
    }

    pub async fn restore(&self, pool: &PgPool) {
        for definition in &self.0 {
            sqlx::raw_sql(definition)
                .execute(pool)
                .await
                .expect("the lock step back");
        }
    }
}
