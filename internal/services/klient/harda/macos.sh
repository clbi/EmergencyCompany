#!/bin/sh
# Härdning av Mac-klienter (ADR 0016), enligt CCCP:s profil baseline. Körs
# som root av ec-klient när skriptet ändras och en gång per dygn. FileVault
# slås inte på här, eftersom det kräver användarens lösenord. Skriver ett fel
# per rad på stderr och avslutar med 1 om något steg misslyckades.
set -u
fel=0
steg() {
	namn=$1
	shift
	if ! "$@"; then
		echo "$namn misslyckades" >&2
		fel=1
	fi
}
lw=/Library/Preferences/com.apple.loginwindow
fw=/usr/libexec/ApplicationFirewall/socketfilterfw

inloggning() {
	defaults write $lw GuestEnabled -bool false &&
		defaults write $lw RetriesUntilHint -int 0 &&
		defaults write $lw LoginwindowText -string "Endast behöriga användare. All användning loggas." &&
		defaults write $lw SHOWFULLNAME -bool true || return 1
	defaults delete $lw autoLoginUser >/dev/null 2>&1
	rm -f /etc/kcpassword
	# Skärmsläckare efter 15 minuter med lösenord direkt, för alla användare.
	defaults write /Library/Preferences/com.apple.screensaver idleTime -int 900 &&
		defaults write /Library/Preferences/com.apple.screensaver askForPassword -bool true &&
		defaults write /Library/Preferences/com.apple.screensaver askForPasswordDelay -int 0
}

losenord() {
	f=$(mktemp) || return 1
	cat >"$f" <<'X'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>policyCategoryAuthentication</key>
	<array>
		<dict>
			<key>policyContent</key>
			<string>(policyAttributeFailedAuthentications &lt; policyAttributeMaximumFailedAuthentications) OR (policyAttributeCurrentTime &gt; (policyAttributeLastFailedAuthenticationTime + autoEnableInSeconds))</string>
			<key>policyIdentifier</key>
			<string>ec-sparr</string>
			<key>policyParameters</key>
			<dict>
				<key>autoEnableInSeconds</key>
				<integer>900</integer>
				<key>policyAttributeMaximumFailedAuthentications</key>
				<integer>5</integer>
			</dict>
		</dict>
	</array>
	<key>policyCategoryPasswordContent</key>
	<array>
		<dict>
			<key>policyContent</key>
			<string>policyAttributePassword matches '.{14,}+'</string>
			<key>policyIdentifier</key>
			<string>ec-langd</string>
			<key>policyParameters</key>
			<dict>
				<key>minimumLength</key>
				<integer>14</integer>
			</dict>
		</dict>
	</array>
</dict>
</plist>
X
	pwpolicy -setaccountpolicies "$f" >/dev/null
	r=$?
	rm -f "$f"
	return $r
}

skydd() {
	spctl --global-enable >/dev/null 2>&1 || spctl --master-enable >/dev/null 2>&1
	$fw --setglobalstate on >/dev/null && $fw --setstealthmode on >/dev/null && $fw --setallowsigned on >/dev/null
}

uppdateringar() {
	su=/Library/Preferences/com.apple.SoftwareUpdate
	defaults write $su AutomaticCheckEnabled -bool true &&
		defaults write $su AutomaticDownload -bool true &&
		defaults write $su CriticalUpdateInstall -bool true &&
		defaults write $su ConfigDataInstall -bool true &&
		defaults write $su AutomaticallyInstallMacOSUpdates -bool true &&
		defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool true
}

tid() {
	systemsetup -setusingnetworktime on >/dev/null 2>&1
}

delning() {
	launchctl disable system/com.apple.screensharing
	launchctl bootout system/com.apple.screensharing >/dev/null 2>&1
	launchctl disable system/com.apple.smbd
	launchctl bootout system/com.apple.smbd >/dev/null 2>&1
	launchctl disable system/com.apple.AEServer
	launchctl bootout system/com.apple.AEServer >/dev/null 2>&1
	launchctl disable system/org.apache.httpd
	launchctl bootout system/org.apache.httpd >/dev/null 2>&1
	launchctl disable system/com.apple.nfsd
	launchctl bootout system/com.apple.nfsd >/dev/null 2>&1
	ks=/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart
	[ -x $ks ] && $ks -deactivate -configure -access -off >/dev/null 2>&1
	command -v cupsctl >/dev/null && cupsctl --no-share-printers >/dev/null 2>&1
	defaults write /Library/Preferences/SystemConfiguration/com.apple.nat NAT -dict Enabled -int 0
	defaults write /Library/Preferences/com.apple.AppleFileServer guestAccess -bool false
	defaults write /Library/Preferences/SystemConfiguration/com.apple.smb.server AllowGuestAccess -bool false
	true
}

ssh_() {
	[ -d /etc/ssh/sshd_config.d ] || return 0
	cat >/etc/ssh/sshd_config.d/060-ec-harda.conf <<'X'
# Härdning (ADR 0016).
PermitRootLogin no
PermitEmptyPasswords no
MaxAuthTries 4
X11Forwarding no
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
X
	chmod 0600 /etc/ssh/sshd_config.d/060-ec-harda.conf
	if ! /usr/sbin/sshd -t 2>/dev/null; then
		rm -f /etc/ssh/sshd_config.d/060-ec-harda.conf
		return 1
	fi
}

sudo_() {
	printf '# Härdning (ADR 0016).\nDefaults timestamp_timeout=15\nDefaults use_pty\n' >/etc/sudoers.d/60-ec-harda
	chmod 0440 /etc/sudoers.d/60-ec-harda
	if ! visudo -cq; then
		rm -f /etc/sudoers.d/60-ec-harda
		return 1
	fi
}

filer() {
	[ -f /etc/asl/com.apple.install ] && sed -i '' -E 's/ttl=[0-9]+/ttl=365/' /etc/asl/com.apple.install
	for h in /Users/*; do
		case $h in /Users/Shared | /Users/Guest) continue ;; esac
		[ -d "$h" ] && chmod og-rwx "$h"
	done
	true
}

steg inloggning inloggning
steg lösenord losenord
steg skydd skydd
steg uppdateringar uppdateringar
steg tid tid
steg delning delning
steg ssh ssh_
steg sudo sudo_
steg filer filer
exit $fel
