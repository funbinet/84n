ALTER TABLE runs ADD COLUMN stage TEXT;
ALTER TABLE runs ADD COLUMN failure_reason TEXT;
ALTER TABLE runs ADD COLUMN run_dir TEXT;
ALTER TABLE runs ADD COLUMN raw_stdout_path TEXT;
ALTER TABLE runs ADD COLUMN raw_stderr_path TEXT;
ALTER TABLE runs ADD COLUMN manifest_path TEXT;
ALTER TABLE runs ADD COLUMN processed_txt_path TEXT;
ALTER TABLE runs ADD COLUMN processed_json_path TEXT;
