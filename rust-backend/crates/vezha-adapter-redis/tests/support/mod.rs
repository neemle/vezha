//! What the plain tests (`model_redis.rs`, the in-process server) and the real-Redis tests (`real_redis.rs`) share: the raw checks
//! of the Redis semantics the adapter stands on. They run against BOTH servers, so the model of the plain tests is held to a real
//! Redis 7 on exactly the points the adapter depends on (a model that disagrees with the server fails `real_redis.rs`).

use redis::aio::ConnectionManager;
use redis::{FromRedisValue, RedisResult};

/// One raw command, arguments as bytes.
pub async fn raw<T: FromRedisValue>(
    connection: &mut ConnectionManager,
    args: &[&[u8]],
) -> RedisResult<T> {
    let mut command = redis::cmd(std::str::from_utf8(args[0]).expect("a command name"));
    for arg in &args[1..] {
        command.arg(*arg);
    }
    command.query_async::<T>(connection).await
}

pub async fn ok<T: FromRedisValue>(connection: &mut ConnectionManager, args: &[&str]) -> T {
    let bytes: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    raw::<T>(connection, &bytes)
        .await
        .unwrap_or_else(|e| panic!("{args:?}: {e}"))
}

pub async fn fails(connection: &mut ConnectionManager, args: &[&str]) -> redis::RedisError {
    let bytes: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
    match raw::<redis::Value>(connection, &bytes).await {
        Err(error) => error,
        Ok(value) => panic!("{args:?} was expected to fail and answered {value:?}"),
    }
}

/// The behaviours of `SET` / `GET` / `TTL` the adapter relies on, as a real Redis 7 shows them. `tag` makes every key unique to the
/// caller (a real server is shared by parallel tests).
pub async fn conformance(c: &mut ConnectionManager, tag: &str) {
    let k = format!("{tag}:a");
    let k2 = format!("{tag}:b");
    let k3 = format!("{tag}:c");
    let missing = format!("{tag}:missing");

    // SET .. EX stores the value with a time to live in whole seconds
    ok::<()>(c, &["SET", &k, "v1", "EX", "30"]).await;
    assert_eq!(
        ok::<Option<Vec<u8>>>(c, &["GET", &k]).await,
        Some(b"v1".to_vec())
    );
    let ttl: i64 = ok(c, &["TTL", &k]).await;
    assert!((29..=30).contains(&ttl), "EX is seconds: ttl {ttl}");

    // F5: a MISS. As an `Option` it is `None`; read as a `Vec<u8>` (the way `read_telemetry_from_redis` reads it today) it is the
    // EMPTY vector, the same as a stored empty value
    assert_eq!(ok::<Option<Vec<u8>>>(c, &["GET", &missing]).await, None);
    assert_eq!(
        ok::<Vec<u8>>(c, &["GET", &missing]).await,
        Vec::<u8>::new(),
        "F5: today's read cannot tell a miss from an empty value"
    );

    // an empty value is a value, not a miss, once read as an `Option`
    ok::<()>(c, &["SET", &k2, "", "EX", "30"]).await;
    assert_eq!(
        ok::<Option<Vec<u8>>>(c, &["GET", &k2]).await,
        Some(Vec::new())
    );
    assert_eq!(ok::<Vec<u8>>(c, &["GET", &k2]).await, Vec::<u8>::new());

    // SET .. NX on a key that exists: nil, the value and the time to live are left alone
    let nx: Option<String> = ok(c, &["SET", &k, "other", "NX", "EX", "100"]).await;
    assert_eq!(nx, None, "NX on an existing key answers nil");
    assert_eq!(
        ok::<Option<Vec<u8>>>(c, &["GET", &k]).await,
        Some(b"v1".to_vec())
    );
    let ttl: i64 = ok(c, &["TTL", &k]).await;
    assert!(
        ttl <= 30,
        "a replay does not extend the time to live: {ttl}"
    );

    // SET .. NX on a missing key: set, with its time
    let nx: Option<String> = ok(c, &["SET", &k3, "1", "NX", "EX", "5"]).await;
    assert_eq!(nx.as_deref(), Some("OK"));
    let ttl: i64 = ok(c, &["TTL", &k3]).await;
    assert!((4..=5).contains(&ttl), "ttl {ttl}");

    // a time Redis refuses: an error, and nothing written. The adapter clamps to what it can hold so that none reaches it
    for bad in [
        "0",
        "-1",
        "9223372036854775807",
        "18446744073709551615",
        "abc",
    ] {
        let kx = format!("{tag}:bad");
        let error = fails(c, &["SET", &kx, "v", "EX", bad]).await;
        assert_eq!(
            error.kind(),
            redis::ErrorKind::ResponseError,
            "EX {bad}: {error}"
        );
        assert_eq!(
            ok::<Option<Vec<u8>>>(c, &["GET", &kx]).await,
            None,
            "EX {bad} wrote nothing"
        );
    }
    // the clamp of the adapter is accepted
    let kc = format!("{tag}:century");
    ok::<()>(c, &["SET", &kc, "v", "EX", "3153600000"]).await;
    let ttl: i64 = ok(c, &["TTL", &kc]).await;
    assert!(ttl > 3_153_000_000, "a century is held: {ttl}");

    // options that do not go together are a syntax error
    let ks = format!("{tag}:syntax");
    assert_eq!(
        fails(c, &["SET", &ks, "v", "NX", "XX"]).await.kind(),
        redis::ErrorKind::ResponseError
    );
    assert_eq!(
        fails(c, &["SET", &ks, "v", "BOGUS"]).await.kind(),
        redis::ErrorKind::ResponseError
    );

    // a key that holds another type: GET is WRONGTYPE, SET NX finds the key and answers nil, a plain SET replaces it
    let kl = format!("{tag}:list");
    let pushed: i64 = ok(c, &["RPUSH", &kl, "x"]).await;
    assert_eq!(pushed, 1);
    let wrong = fails(c, &["GET", &kl]).await;
    assert_eq!(wrong.code(), Some("WRONGTYPE"), "{wrong}");
    let nx: Option<String> = ok(c, &["SET", &kl, "1", "NX", "EX", "5"]).await;
    assert_eq!(nx, None, "NX finds a key of any type");

    // the bytes are binary-safe, and an argument is ONE argument whatever it holds
    let kb = format!("{tag}:binary");
    let all: Vec<u8> = (0..=255u8).collect();
    raw::<()>(c, &[b"SET", kb.as_bytes(), &all, b"EX", b"30"])
        .await
        .expect("a binary value");
    assert_eq!(ok::<Vec<u8>>(c, &["GET", &kb]).await, all);

    // a SET without EX clears the time to live; a SET with EX replaces it
    ok::<()>(c, &["SET", &k, "v2", "EX", "100"]).await;
    let ttl: i64 = ok(c, &["TTL", &k]).await;
    assert!(
        (99..=100).contains(&ttl),
        "a rewrite gives a new time: {ttl}"
    );
    ok::<()>(c, &["SET", &k, "v3"]).await;
    let ttl: i64 = ok(c, &["TTL", &k]).await;
    assert_eq!(ttl, -1, "a SET without EX keeps no time to live");
    let ttl: i64 = ok(c, &["TTL", &missing]).await;
    assert_eq!(ttl, -2, "a missing key has no time");
}
