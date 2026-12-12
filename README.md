# WordPress Remediation Script

A Bash utility for auditing and performing a limited set of maintenance/remediation actions on WordPress installations hosted under **cPanel/WHM** or **Plesk** accounts.

It discovers WordPress installations beneath selected system accounts, runs WordPress core and plugin integrity checks, inventories component versions, reports administrator accounts and available updates, and then performs several changes to each detected installation.

> **Important: this is not a read-only scanner or a complete malware-removal tool.** In its normal mode, the script automatically modifies every WordPress installation it discovers for the selected account(s). Review the behaviour and take verified backups before running it against production sites.

## Contents

- [What it does](#what-it-does)
- [What it does not do](#what-it-does-not-do)
- [Platform and requirements](#platform-and-requirements)
- [Run directly from GitHub](#run-directly-from-github)
- [Usage](#usage)
- [Scan and remediation workflow](#scan-and-remediation-workflow)
- [Generated files](#generated-files)
- [LLM vulnerability-review prompt mode](#llm-vulnerability-review-prompt-mode)
- [Configuration](#configuration)
- [Understanding the results](#understanding-the-results)
- [Operational precautions](#operational-precautions)
- [Troubleshooting](#troubleshooting)
- [Implementation notes and current limitations](#implementation-notes-and-current-limitations)

## What it does

For each selected cPanel or Plesk system account, the script:

1. Resolves the account's home directory using the system account database.
2. Searches beneath that home directory for directories named `wp-content` and treats their parent directories as candidate WordPress document roots.
3. Skips a small set of recognised cache paths.
4. Reads the WordPress core version from `wp-includes/version.php`.
5. Resolves a PHP binary that can run WP-CLI for the account/site.
6. Runs the checks below when WP-CLI is available:
   - WordPress core checksum verification.
   - WordPress plugin checksum verification for checksum-verifiable plugins.
   - Plugin and theme version/update inventory.
   - WordPress administrator account listing.
7. Searches `wp-content/uploads` for PHP files.
8. Records the site, core, plugin and theme versions in an inventory file.
9. Performs the remediation actions described in [Scan and remediation workflow](#scan-and-remediation-workflow).
10. Writes terminal output to a plain-text report and an HTML-formatted report.

The script runs WP-CLI as the relevant hosting account rather than as root. Root privileges are nevertheless normally required for account discovery and for switching to the account with `su`.

## What it does not do

The script should not be treated as a substitute for a dedicated malware scanner, a forensic investigation, or a complete WordPress cleanup.

In particular, it does **not**:

- Identify every type of malicious file, web shell, backdoor, or database infection.
- Perform a full filesystem malware scan.
- Inspect database content for injected scripts, malicious users, or unauthorised changes.
- Verify theme checksums.
- Guarantee that every plugin can be checksum-verified. Premium, custom, modified, and non-WordPress.org components may not have a usable WordPress.org checksum source.
- Automatically update plugins or themes.
- Automatically remove suspicious plugins, themes, PHP files, administrator accounts, or other suspected malware.
- Reset WordPress administrator passwords, hosting-account passwords, database passwords, SSH credentials, or FTP credentials.
- Replace a security review or manual validation of reported findings.

A PHP file in `wp-content/uploads` is flagged for review; the script does not decide whether it is malicious or delete it.

## Platform and requirements

### Supported hosting panels

- cPanel/WHM
- Plesk

The panel is detected from the presence of the cPanel or Plesk installation directories. If neither is found, the script labels the panel as `unknown`; account discovery still relies on system accounts and their home directories.

### Required access

Run the script as `root` or another account with equivalent privileges to:

- Read the selected accounts' home directories.
- Query system accounts with `getent` and `id`.
- Switch to each hosting account using `su`.
- Execute the required filesystem operations.

The script does not currently enforce a root check at startup. Running it without sufficient privileges can result in incomplete discovery or failed operations.

### Software and commands

The script expects the following utilities to be available:

- Bash
- PHP CLI with the Phar extension enabled
- WP-CLI
- `python3` (used to build the HTML report)
- `getent`, `id`, `find`, `grep`, `cut`, `awk`, `sed`, `sort`, `ls`, `date`
- `timeout`, `setsid`, `su`, `mktemp`, and `tee`

WP-CLI must be installed at one of these locations:

- `/usr/local/bin/wp`
- `/usr/bin/wp`

The script checks these two locations; it does not search the full `PATH` for WP-CLI.

For checksum verification and version/update information, the server may need outbound network access to the relevant WordPress.org services.

## Run directly from GitHub

The script is designed to be run directly from the GitHub raw URL. **You do not need to install it, clone the repository, or save the script on the server.** Bash downloads the script and executes it through process substitution.

Repository script: [`wp_remediation.sh`](https://github.com/anoopmedackal/WP_Security_report/blob/main/wp_remediation.sh)

Raw script URL:

```text
https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh
```

Requirements for this execution method:

- Run the command from a Bash-compatible shell (the examples below use Bash).
- `curl` must be installed and the server must be able to reach `raw.githubusercontent.com`.
- The script's normal runtime requirements still apply, including root-level access for account discovery and `su`, PHP CLI, WP-CLI, and the other utilities listed above.

> **Security note:** This method executes the current contents of the remote `main` branch. Review the script before running it and ensure you trust the repository and the source URL. The contents can change whenever the branch is updated. For change-controlled production use, consider reviewing and using a specific commit URL rather than tracking `main`.

The examples below use `curl -fsSL` instead of `curl -s`: `-f` makes HTTP errors fail, `-sS` keeps output quiet while still displaying curl errors, and `-L` follows redirects. If you prefer the exact quiet form, `curl -s` can be used as in the examples you originally specified, but it does not provide the same HTTP-error handling.

## Usage

### Option 1 — Pass usernames as arguments

Pass one or more cPanel/Plesk system usernames after the process-substitution command:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) user1 user2 user3
```

Using the exact `curl -s` form is also possible:

```bash
bash <(curl -s https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) user1 user2 user3
```

### Option 2 — Interactive mode (paste usernames, then press Ctrl+D)

Run the command without account arguments:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh)
```

When prompted, paste or type the account usernames. You can enter them space-separated or paste multiple lines. Press `Ctrl+D` on a new line to signal end-of-input and start processing.

### Run with a custom report directory

Environment variables can be set before the `bash` command:

```bash
REPORT_DIR=/var/log/wp-remediation \
  bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) user1 user2
```

The script itself is not saved to the server, but reports, inventories and generated LLM prompts are still written to the server. The default output directory is `/root/wp_remediation_reports/`.

The script validates each supplied username against the system account database. Invalid usernames are skipped.

## Scan and remediation workflow

The normal mode performs checks and then attempts the following actions for each discovered WordPress installation.

| Stage | Operation | Behaviour |
|---|---|---|
| Discovery | Locate `wp-content` directories | Uses filesystem discovery beneath the account home directory. |
| Core version | Read `wp-includes/version.php` | Skips the installation if a core version cannot be detected. |
| WP-CLI/PHP | Test WP-CLI with candidate PHP binaries | Runs WP-CLI as the hosting account; caches the working PHP binary for that account during the run. |
| Core integrity | `wp core verify-checksums` | Reports unexpected or modified core files when WP-CLI returns recognisable output. |
| Uploads review | Find `*.php` beneath `wp-content/uploads` | Lists PHP files for manual investigation; does not delete them. |
| Plugin integrity | `wp plugin verify-checksums --all` | Reports plugins with additional files where the command provides the expected output. |
| Plugin inventory | `wp plugin list` | Records installed version, status and available update version. |
| Theme inventory | `wp theme list` | Records installed version, status and available update version. |
| Administrator review | `wp user list --role=administrator` | Lists administrator IDs, usernames, email addresses and registration dates. |
| Core restoration | `wp core download --force --skip-content --version=...` | Re-downloads the currently installed WordPress core version. The `wp-content` directory is excluded. |
| PHP permissions | `chmod 644` on PHP files | Sets every discovered `*.php` file beneath the document root to mode `644`. |
| Database maintenance | `wp core update-db` | Applies pending WordPress database updates, if any. |
| Authentication salts | `wp config shuffle-salts` | Replaces the WordPress authentication keys and salts in `wp-config.php`. |

### Important effects of the remediation actions

- **Core files are overwritten:** `wp core download --force` replaces WordPress core files with the official files for the version already installed. It does not upgrade WordPress to a newer version.
- **`wp-content` is not restored:** plugins, themes, uploads and other content under `wp-content` are not replaced by the core download operation.
- **PHP file permissions are changed:** every PHP file found beneath the document root is set to `644`. This may change intentional custom permissions. Review any application-specific permission requirements before running the script.
- **The database may be modified:** `wp core update-db` can apply database schema updates.
- **Existing login sessions are invalidated:** changing WordPress salts normally invalidates authentication cookies and requires users to sign in again.
- **No automatic rollback is provided:** the script does not create a backup or restore point before making these changes.

If WP-CLI cannot run for an installation, WP-CLI-dependent checks and actions are skipped. The script still attempts the filesystem PHP-file permission change for that installation.

## Generated files

By default, output is written to:

```text
/root/wp_remediation_reports/
```

A timestamp is added to each run.

| File or directory | Purpose |
|---|---|
| `wp_report_<timestamp>.txt` | Plain-text record of the scan, findings, actions and summary. |
| `wp_report_<timestamp>.html` | HTML rendering of the terminal output, including colour formatting. |
| `wp_inventory_<timestamp>.tsv` | Machine-readable site, core, plugin and theme inventory. Despite the `.tsv` extension, records are pipe-delimited (`|`). |
| `llm_prompts_<timestamp>/` | Directory containing generated LLM vulnerability-review prompts when prompt mode is run. |

Example:

```text
/root/wp_remediation_reports/
├── wp_report_2026-12-12_10-30-00.txt
├── wp_report_2026-12-12_10-30-00.html
├── wp_inventory_2026-12-12_10-30-00.tsv
└── llm_prompts_2026-12-12_10-35-00/
    ├── account1_llm_prompt.txt
    └── account2_llm_prompt.txt
```

The example timestamps and filenames are illustrative.

The HTML report is generated when the scan process exits. The report includes the captured terminal output; it is not a separate analysis engine.

## LLM vulnerability-review prompt mode

The `--llm-prompt` mode creates text prompts from a previously generated scan inventory. It does **not** run the normal scan/remediation workflow and does not modify WordPress sites.

The generated prompt instructs an LLM with live web access to research publicly disclosed vulnerabilities affecting the exact inventoried WordPress core, plugin and theme versions, then produce:

1. An internal technical summary for the hosting technician.
2. A plain-language customer email covering qualifying findings.

The prompt asks the reviewing LLM to check sources such as Wordfence Intelligence, Patchstack, WPScan/WPVulnerability, NVD, CISA KEV, WordPress.org changelogs and vendor advisories. It also instructs the LLM not to invent CVEs, affected-version ranges, fixed versions or source links.

**The script itself does not perform vulnerability research.** It only builds the prompt and inserts the inventory. The generated prompt must be submitted to an LLM that can browse the web. Review the resulting research and customer email manually before relying on or sending them.

### Build prompts from the newest scan

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt
```

When run interactively, the script can show up to the ten newest text reports. Press Enter to use the newest report, or select another report.

If a matching inventory already exists, it is used without rerunning WP-CLI.

### Use a specific scan report

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt \
  --report wp_report_2026-12-12_10-30-00.txt
```

A full path can also be supplied:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt \
  --report /root/wp_remediation_reports/wp_report_2026-12-12_10-30-00.txt
```

When a text report is selected, the script looks for the inventory with the matching timestamp. If it is missing, the script attempts to rebuild it using a light, read-only WP-CLI pass. This rebuild reads core, plugin and theme versions; it does not run the normal remediation actions. In an interactive terminal, the script asks before rebuilding.

### Use an inventory file directly

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt \
  --report wp_inventory_2026-12-12_10-30-00.tsv
```

### Generate prompts for selected accounts only

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt \
  --report wp_report_2026-12-12_10-30-00.txt \
  account1 account2
```

Account names must exist in the selected inventory. Accounts not present are skipped with a warning.

### Prompt severity scope

By default, the generated prompt asks the LLM to report **Medium, High and Critical** vulnerabilities.

Override the scope with `LLM_SEVERITY_SCOPE`:

```bash
LLM_SEVERITY_SCOPE="High and Critical" \
  bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) --llm-prompt
```

This changes the requested severity scope in the generated prompt; it does not change the scan checks or independently validate vulnerability severity.

## Configuration

The script supports these environment variables:

| Variable | Default | Description |
|---|---|---|
| `REPORT_DIR` | `/root/wp_remediation_reports` | Directory for reports, inventories and generated prompt directories. |
| `WP_PHP_BIN` | Automatic per-account selection | Forces the PHP CLI binary used for WP-CLI. The path must be executable and usable by the hosting account. |
| `LLM_SEVERITY_SCOPE` | `Medium, High and Critical` | Severity scope inserted into generated LLM prompts. |

### Force a PHP binary

```bash
WP_PHP_BIN=/opt/plesk/php/8.2/bin/php \
  bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) account1
```

Use this only if the selected PHP binary is compatible with the site's WordPress environment and WP-CLI. A forced binary prevents the script from trying its normal list of alternatives.

### Change the report location and PHP binary together

```bash
REPORT_DIR=/var/log/wp-remediation \
WP_PHP_BIN=/usr/bin/php \
  bash <(curl -fsSL https://raw.githubusercontent.com/anoopmedackal/WP_Security_report/main/wp_remediation.sh) account1 account2
```

## Understanding the results

### Core checksum findings

A successful core checksum verification indicates that the files covered by the WordPress checksum data match the expected checksums and that no unexpected core files were reported by the command.

A modified or unexpected file is an investigation lead, not proof of malware. Custom modifications, incomplete updates, or legitimate extensions can also affect integrity checks.

### Plugin checksum findings

The plugin checksum check can identify added files for plugins with available checksum data. It is not a complete integrity check for every plugin, and the script does not perform equivalent theme checksum verification.

### PHP files in uploads

PHP files beneath `wp-content/uploads` deserve review because uploads directories generally should not need executable PHP content. Do not delete a file solely because it was listed; establish whether it is legitimate and preserve evidence where an incident investigation is underway.

### Available updates

The report shows the installed and available versions returned by WP-CLI. It does not install those updates. Confirm compatibility, take a backup, and plan updates separately.

### Administrator accounts

Review the listed administrator accounts for unfamiliar usernames, addresses, or registration dates. The script only reports the accounts; it does not disable or remove them.

### WP-CLI unavailable

When the script cannot find a PHP/WP-CLI combination that can access the site, it skips the WP-CLI-based checks and actions for that installation. Treat that section as **not checked**, not as a clean result.

## Operational precautions

1. **Take and verify a full backup before running the script.** Include the database and all site files, and confirm that the backup can be restored.
2. **Test on a staging site or a non-critical account first.** Confirm that the core restoration, permission changes, database update and salt rotation are acceptable for the hosted applications.
3. **Understand the scope of discovery.** The script processes every candidate WordPress installation found beneath each selected account's home directory. This can include staging, development, backup or abandoned copies if they contain a `wp-content` directory.
4. **Review the discovered paths.** Do not assume that every `wp-content` directory is a live production site.
5. **Plan for session invalidation.** Users may need to log in again after the salts are shuffled.
6. **Review special PHP permissions.** The script applies `644` to all PHP files under each detected document root.
7. **Protect reports and inventories.** They can contain customer account information, document roots, site URLs and administrator email addresses. Store and share them accordingly.
8. **Review findings manually.** A checksum mismatch or PHP file in uploads is not, by itself, conclusive evidence of compromise.
9. **Do not treat a successful run as proof of a clean site.** The script has a defined set of checks and does not inspect all files, database content, persistence mechanisms or runtime behaviour.
10. **Keep incident evidence.** If the server is under active investigation, preserve relevant files, logs and metadata before overwriting core files or changing permissions.

## Troubleshooting

### `WP-CLI not found`

Install WP-CLI at `/usr/local/bin/wp` or `/usr/bin/wp`, and ensure it is executable. For example, follow the official WP-CLI installation instructions and verify:

```bash
/usr/local/bin/wp --info
```

### `WP-CLI could not run` for a site

Check the following as the affected hosting account:

- The PHP binary exists and is executable.
- The PHP Phar extension is enabled.
- WP-CLI is readable and executable.
- The account can read the WordPress files.
- The site's `wp-config.php` is valid and database connectivity works.
- Required PHP extensions are available.
- The PHP binary is compatible with the site's configuration.

You can test a candidate PHP binary manually:

```bash
/opt/plesk/php/8.2/bin/php -m | grep -i Phar
```

Then test WP-CLI as the hosting account from the site's document root (the downloaded script does not need to be present for this test):

```bash
su - ACCOUNT_USERNAME -s /bin/bash
cd /path/to/wordpress
/opt/plesk/php/8.2/bin/php /usr/local/bin/wp --info
/usr/local/bin/wp option get siteurl --skip-plugins --skip-themes
```

If necessary, specify a known-good binary with `WP_PHP_BIN`.

### HTML report is missing

The HTML report is built on script exit and requires `python3`. Check that Python 3 is installed and that the executing user can write to `REPORT_DIR`. The plain-text report may still be available if HTML generation fails.

### Inventory is missing or empty

Check the scan output for WP-CLI errors. Sites for which WP-CLI could not run may have only a core version recorded, without plugin or theme inventory. In prompt mode, a missing inventory associated with a text report can be rebuilt with the read-only inventory pass.

### No WordPress installations found

Confirm that the supplied username is a valid system account, inspect its home directory, and verify that the WordPress installation contains a `wp-content` directory. The script does not use the panel's domain metadata to discover sites.

## Implementation notes and current limitations

- The script's normal mode combines auditing and remediation; there is no dry-run flag in the current implementation.
- Discovery is based on filesystem paths, not cPanel or Plesk domain/subscription metadata.
- Cache exclusions are pattern-based and limited to the paths listed in the script.
- The script reads the core version from `wp-includes/version.php`; installations with missing or non-standard core files may be skipped.
- WP-CLI commands are executed through a constructed shell command as the hosting account. Unusual characters in document-root paths may cause command parsing problems; avoid unusual path names and consider hardening command construction before using the script in untrusted environments.
- The `.tsv` inventory is actually pipe-delimited, with record types such as `META`, `SITE`, `PLUGIN` and `THEME`.
- The generated LLM prompt is a research instruction, not a vulnerability verdict. Advisory applicability and customer-facing recommendations require independent review.
- The script currently does not create backups, provide rollback, or emit a machine-readable success/failure status for every individual action.

## Recommended operating pattern

For production use:

1. Review the script and its target account list.
2. Take verified backups and preserve incident evidence.
3. Run the script against one test or low-risk account.
4. Review the TXT and HTML reports, including every discovered document root.
5. Validate the effects of core restoration, PHP permission changes, database maintenance and salt rotation.
6. Run against additional accounts in controlled batches.
7. Review the generated inventory and, if needed, build LLM prompts for version-specific vulnerability research.
8. Independently verify all findings and coordinate any plugin/theme updates or malware removal as a separate, approved task.

---

**Project note:** This README describes the behaviour implemented in the current `wp-remediation.sh` script. If the script's commands, supported panels, output formats or environment variables change, update this document accordingly.
