pub fn run(job: &Job) {
    // two arguments: shaped like a database call, silenced by [[ignore]] in architecture.toml
    job.execute(1, 2);
}
