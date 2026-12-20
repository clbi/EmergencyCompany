#!/bin/sh
# Härdning av Linux-klienter (ADR 0016), enligt CCCP:s profil baseline och
# samma inställningar som dirigent och värdar har i USB-imagen. Körs som root
# av ec-klient när skriptet ändras och en gång per dygn. Fungerar på Debian-
# och Ubuntu-familjen och på Fedora/RHEL. Skriver ett fel per rad på stderr
# och avslutar med 1 om något steg misslyckades.
set -u
fel=0
steg() { # steg namn kommando...
	namn=$1
	shift
	if ! "$@"; then
		echo "$namn misslyckades" >&2
		fel=1
	fi
}
skriv() { # skriv sökväg läge < innehåll
	mkdir -p "$(dirname "$1")" && cat >"$1.ec-ny" && chmod "$2" "$1.ec-ny" && mv -f "$1.ec-ny" "$1"
}
har() { command -v "$1" >/dev/null 2>&1; }

if har apt-get; then familj=debian; elif har dnf; then familj=redhat; else familj=okand; fi

paket() {
	case $familj in
	debian) DEBIAN_FRONTEND=noninteractive apt-get install -y -q auditd libpam-pwquality >/dev/null ;;
	redhat) dnf install -y -q audit libpwquality >/dev/null ;;
	*) echo "okänd distribution, installerar inga paket" >&2; return 1 ;;
	esac
}

karna() {
	skriv /etc/sysctl.d/60-ec-harda.conf 0644 <<'X'
# Härdning (ADR 0016), från EmergencyCompanys klienthantering.
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.tcp_syncookies = 1
X
	sysctl -q --system >/dev/null 2>&1 || true
	skriv /etc/modprobe.d/60-ec-harda.conf 0644 <<'X'
# Härdning (ADR 0016).
install cramfs /bin/false
install freevxfs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install jffs2 /bin/false
install dccp /bin/false
install rds /bin/false
install sctp /bin/false
install tipc /bin/false
X
	printf '# Härdning (ADR 0016).\n* hard core 0\n' | skriv /etc/security/limits.d/60-ec-coredump.conf 0644
}

konton() {
	satt() {
		if grep -Eq "^[[:space:]]*#?[[:space:]]*$2([[:space:]]|$)" "$1"; then
			sed -i -E "s|^[[:space:]]*#?[[:space:]]*$2([[:space:]].*)?$|$2 $3|" "$1"
		else
			printf '%s %s\n' "$2" "$3" >>"$1"
		fi
	}
	satt /etc/login.defs PASS_MAX_DAYS 365
	satt /etc/login.defs PASS_MIN_DAYS 1
	satt /etc/login.defs PASS_WARN_AGE 7
	satt /etc/login.defs ENCRYPT_METHOD YESCRYPT
	if [ -f /etc/default/useradd ]; then
		if grep -q '^#\?[[:space:]]*INACTIVE=' /etc/default/useradd; then
			sed -i -E 's/^#?[[:space:]]*INACTIVE=.*/INACTIVE=45/' /etc/default/useradd
		else
			echo INACTIVE=45 >>/etc/default/useradd
		fi
	fi
	printf '# Härdning (ADR 0016).\nminlen = 14\nminclass = 3\nretry = 3\nenforce_for_root\n' |
		skriv /etc/security/pwquality.conf.d/60-ec-harda.conf 0644
	printf '# Härdning (ADR 0016).\ndeny = 5\nunlock_time = 900\nfail_interval = 900\naudit\n' |
		skriv /etc/security/faillock.conf 0644
	printf '# Härdning (ADR 0016).\nremember = 24\nenforce_for_root\n' | skriv /etc/security/pwhistory.conf 0644
	printf '# Härdning (ADR 0016).\nreadonly TMOUT=900\nexport TMOUT\n' | skriv /etc/profile.d/60-ec-tmout.sh 0644
	if [ -f /etc/pam.d/su ] && ! grep -Eq '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su; then
		sed -i '1a auth       required   pam_wheel.so use_uid' /etc/pam.d/su
	fi
	case $familj in
	debian)
		skriv /usr/share/pam-configs/ec-faillock 0644 <<'X'
Name: Spärr efter felaktiga inloggningar (EmergencyCompany)
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die]	pam_faillock.so authfail
X
		skriv /usr/share/pam-configs/ec-faillock-notify 0644 <<'X'
Name: Räkna och nollställ felaktiga inloggningar (EmergencyCompany)
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite	pam_faillock.so preauth
Account-Type: Primary
Account:
	required	pam_faillock.so
X
		skriv /usr/share/pam-configs/ec-pwhistory 0644 <<'X'
Name: Lösenordshistorik (EmergencyCompany)
Default: yes
Priority: 1023
Password-Type: Primary
Password:
	requisite	pam_pwhistory.so remember=24 enforce_for_root use_authtok
X
		pam-auth-update --package --enable pwquality ec-pwhistory ec-faillock ec-faillock-notify
		;;
	redhat)
		har authselect && authselect enable-feature with-faillock >/dev/null &&
			authselect enable-feature with-pwhistory >/dev/null 2>&1
		;;
	esac
	chmod 0700 /root
	chmod 0644 /etc/passwd /etc/group
	# RHEL har redan 0000 på shadow; Debian ska ha 0640 root:shadow.
	[ $familj = debian ] && chmod 0640 /etc/shadow /etc/gshadow
	# Ingen automatisk inloggning i GDM.
	for f in /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
		[ -f "$f" ] && sed -i -E 's/^[[:space:]]*AutomaticLoginEnable[[:space:]]*=.*/AutomaticLoginEnable=false/' "$f"
	done
	# Skärmlås efter 15 minuter i GNOME.
	if [ -d /etc/dconf ]; then
		skriv /etc/dconf/db/local.d/60-ec-harda 0644 <<'X'
[org/gnome/desktop/session]
idle-delay=uint32 900

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 0
X
		skriv /etc/dconf/db/local.d/locks/60-ec-harda 0644 <<'X'
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
X
		har dconf && dconf update
	fi
	true
}

sudo_() {
	har sudo || return 0
	printf '# Härdning (ADR 0016).\nDefaults use_pty\nDefaults timestamp_timeout=15\nDefaults logfile="/var/log/sudo.log"\n' |
		skriv /etc/sudoers.d/60-ec-harda 0440
	if har visudo && ! visudo -cq; then
		rm -f /etc/sudoers.d/60-ec-harda
		return 1
	fi
}

ssh_() {
	[ -d /etc/ssh/sshd_config.d ] || return 0
	skriv /etc/ssh/sshd_config.d/60-ec-harda.conf 0600 <<'X'
# Härdning (ADR 0016).
PermitRootLogin no
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
MaxAuthTries 4
LogLevel VERBOSE
X11Forwarding no
PermitUserEnvironment no
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512
ClientAliveInterval 300
ClientAliveCountMax 3
LoginGraceTime 60
MaxSessions 10
Banner /etc/issue.net
UsePAM yes
X
	chmod 0600 /etc/ssh/sshd_config
	if har sshd && sshd -t 2>/dev/null; then
		systemctl reload ssh.service sshd.service >/dev/null 2>&1 || true
	elif har sshd; then
		rm -f /etc/ssh/sshd_config.d/60-ec-harda.conf
		return 1
	fi
}

banner() {
	printf 'Endast behöriga användare. All användning loggas.\n\n' | skriv /etc/issue 0644
	printf 'Endast behöriga användare. All användning loggas.\n\n' | skriv /etc/issue.net 0644
}

granskning() {
	har auditctl || return 1
	skriv /etc/audit/rules.d/60-ec-harda.rules 0640 <<'X'
## Granskning (ADR 0016), efter CIS. Systemanrop bara för inloggade användare.
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/hostname -p wa -k system-locale
-w /etc/apparmor.d -p wa -k MAC-policy
-w /etc/selinux -p wa -k MAC-policy
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,fchownat,lchown,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation
X
	sed -i -E 's/^max_log_file[[:space:]]*=.*/max_log_file = 32/' /etc/audit/auditd.conf
	systemctl enable --now auditd.service >/dev/null 2>&1
	augenrules --load >/dev/null 2>&1 || true
}

loggar() {
	printf '# Härdning (ADR 0016).\n[Journal]\nStorage=persistent\n' | skriv /etc/systemd/journald.conf.d/60-ec-harda.conf 0644
	systemctl restart systemd-journald.service >/dev/null 2>&1 || true
}

brandvagg() {
	if har ufw; then
		ufw default deny incoming >/dev/null && ufw default allow outgoing >/dev/null && ufw --force enable >/dev/null
	elif har firewall-cmd; then
		systemctl enable --now firewalld.service >/dev/null 2>&1
	else
		echo "ingen brandvägg (ufw eller firewalld) finns" >&2
		return 1
	fi
}

tjanster() {
	for s in avahi-daemon.socket avahi-daemon.service cups-browsed.service; do
		systemctl disable --now "$s" >/dev/null 2>&1 || true
	done
}

steg paket paket
steg kärnan karna
steg konton konton
steg sudo sudo_
steg ssh ssh_
steg banner banner
steg granskning granskning
steg loggar loggar
steg brandvägg brandvagg
steg tjänster tjanster
exit $fel
