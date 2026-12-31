# Block Breached Passwords on Linux

This guide makes `passwd` reject passwords that have appeared in data breaches. Checks use a local file, with no network calls. `pwned` downloads the breached-password hashes, and [passwdqc](https://www.openwall.com/passwdqc/), an existing password checker for Linux, does the blocking.

It is tested on Debian 12 and 13, Ubuntu 22.04 and 24.04, Rocky Linux 9 and 10, and Fedora 43.

!!! warning "Keep a root session open"
    A mistake here can stop everyone, including root, from changing passwords. Try it on a test machine first. On the real one, keep a second root session open until you finish [step 5](#5-test-it).

Run all commands as root, except in step 1.

## 1. Build the filter

Do this once, on any machine with about 100 GB of free disk space and 3 GB of free memory. It needs `pwned` and the `pwqfilter` tool (package `passwdqc` on Debian and Ubuntu, `passwdqc-utils` on Fedora and on Rocky Linux with EPEL).

```bash title="Download the hashes"
pwned offline download hibp-ntlm.txt --single --mode ntlm
```

```bash title="Build the filter"
# Keep passwords seen in breaches at least 10 times.
awk -F: '$2 >= 10' hibp-ntlm.txt > common.txt
# Leave 5% spare room, which this type of filter needs.
pwqfilter --create=$(($(wc -l < common.txt) * 105 / 100)) \
  --pre-hashed --hash-ntlm-cp1252 --output=hibp.pwq < common.txt
```

The filter should be about 2 GB. Including every breached password makes it about 9 GB, for little extra protection. Copy `hibp.pwq` to each machine you want to protect.

## 2. Install the filter and settings

Install the command-line tools first. This does not change how passwords work yet.

=== "Debian and Ubuntu"

    ```bash title="Install the tools (Debian and Ubuntu)"
    apt-get install -y passwdqc
    ```

=== "Rocky Linux"

    ```bash title="Install the tools (Rocky Linux)"
    dnf install -y epel-release
    dnf install -y passwdqc-utils pam_passwdqc
    ```

=== "Fedora"

    ```bash title="Install the tools (Fedora)"
    dnf install -y passwdqc-utils pam_passwdqc
    ```

Then, in the directory that holds `hibp.pwq`:

```bash title="Install the filter and settings"
install -m 644 hibp.pwq /etc/security/hibp.pwq.new
mv /etc/security/hibp.pwq.new /etc/security/hibp.pwq

cat > /etc/security/pwned-passwdqc.conf <<'EOF'
# At least 15 characters, with no rules about character types
min=15,15,15,15,15
max=64
passphrase=0
match=0
similar=permit
# Check root too, and allow three tries
enforce=everyone
retry=3
filter=/etc/security/hibp.pwq
EOF
```

The minimum of 15 characters follows [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) for passwords used without a second factor. To change it, change all five numbers.

## 3. Check the settings

```bash title="Check the settings"
echo passwordpassword | pwqcheck -1 config=/etc/security/pwned-passwdqc.conf
```

This must print `Bad passphrase (appears to be in a database)`. **If it prints anything else, stop here.** The filter is not working.

## 4. Turn it on

=== "Debian and Ubuntu"

    Create the profile **before** installing the module. The package turns itself on as soon as it is installed, with stricter rules and without your filter. This profile takes priority over it.

    ```bash title="Turn it on (Debian and Ubuntu)"
    cat > /usr/share/pam-configs/pwned <<'EOF'
    Name: Breached password filter (passwdqc)
    Default: yes
    Priority: 2048
    Conflicts: passwdqc, pwquality, cracklib
    Password-Type: Primary
    Password:
    	requisite	pam_passwdqc.so config=/etc/security/pwned-passwdqc.conf
    EOF
    apt-get install -y libpam-passwdqc
    pam-auth-update --package
    ```

    A message about "incompatible PAM profiles" is expected if `pwquality` was on. This profile replaces it.

=== "Rocky Linux and Fedora"

    This copies your current `authselect` profile and replaces `pwquality` in the copy.

    ```bash title="Turn it on (Rocky Linux and Fedora)"
    authselect current --raw > /root/authselect-before-pwned
    read -r base features < /root/authselect-before-pwned
    authselect create-profile pwned --base-on="$base"
    sed -i 's|^\(password *requisite *\)pam_pwquality\.so.*|\1pam_passwdqc.so config=/etc/security/pwned-passwdqc.conf|' \
      /etc/authselect/custom/pwned/system-auth /etc/authselect/custom/pwned/password-auth
    authselect select custom/pwned $features
    ```

    If `authselect current` reports no configuration or a `custom/` profile, do not run this. Someone has set up PAM another way, so make the same change there.

Then confirm that the filter is in use:

```bash title="Confirm it is on"
grep 'pam_passwdqc.so config=/etc/security/pwned-passwdqc.conf' /etc/pam.d/common-password /etc/pam.d/system-auth
```

It must print at least one line. An error about the file your system doesn't have is normal.

## 5. Test it

Create a test user and run `passwd` for it. Try `passwordpassword`, which must be rejected with "appears to be in a database". Then try a long random password, which must be accepted. Only then close your spare root session.

## Update the filter

New breaches are added regularly. Build a new filter and repeat the first two commands of "Install the filter and settings". The `mv` replaces the file in one step, so password changes keep working. Don't copy over the file in place, and don't move it straight from a home directory: on systems with SELinux, a moved file keeps a label that `passwd` may not be allowed to read.

## Turn it off

=== "Debian and Ubuntu"

    ```bash title="Turn it off (Debian and Ubuntu)"
    pam-auth-update --package --remove pwned
    rm /usr/share/pam-configs/pwned
    apt-get remove -y libpam-passwdqc
    ```

    If you used `pwquality` before, turn it back on with `pam-auth-update --enable pwquality`.

=== "Rocky Linux and Fedora"

    ```bash title="Turn it off (Rocky Linux and Fedora)"
    authselect select $(cat /root/authselect-before-pwned)
    ```

## Limits

- **Breached passwords with characters outside ASCII are missed**, such as those with "ü". The filter assumes an older text encoding than Linux uses.
- **Some tools skip this check.** `chpasswd` on Rocky Linux and Fedora does, and so does `usermod -p` everywhere. Accounts kept in LDAP or Active Directory need the check there.
- **Existing passwords are not checked**, only new ones. To check existing ones, see [Vault & Active Directory Auditing](vault-auditing.md).
- **passwdqc keeps one rule of its own:** it rejects passwords with too few different characters, such as one letter repeated 18 times.
- **If the filter is missing or damaged, nobody can change a password.** Restore the file, or turn the filter off.
- **On Rocky Linux and Fedora, your copy of the profile does not receive updates** to the original. After a major system upgrade, turn the filter off, delete `/etc/authselect/custom/pwned`, and turn it on again.

The [design](design/linux-password-filter.md) explains why this uses passwdqc and not a `pam_exec` script.
