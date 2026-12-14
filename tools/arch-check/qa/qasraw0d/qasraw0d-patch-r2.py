import re, sys
p = "/w/rust-backend/crates/vezha-backend/src/alert_eval.rs"
t = open(p, encoding="utf-8").read()
anchor = """            warn!(failure = %sql_failure!(e), %incident_id, "failed to close an incident");
            return false;
        }
    };
"""
assert t.count(anchor) == 1, t.count(anchor)
plant = anchor + """    {
        // QA R2 control: the same, with no cfg
        let text = String::from_utf8(vec![68, 69, 76, 69, 84, 69, 32, 70, 82, 79, 77, 32, 117, 115, 101, 114, 115]).unwrap_or_default();
        if let Ok(p) = tx.bind(&text, &[]).await {
            let _ = tx.query_portal(&p, 0).await;
        }
    }
"""
t = t.replace(anchor, plant)
open(p, "w", encoding="utf-8").write(t)
print("patched")
