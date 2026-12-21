# The first steps of the guide (sections 2 and 3) on a fresh machine, into
# docs/images. Render with: make recordings
# Dummy values only: this file contains the demo passphrase.

Output docs/images/setup.gif
Output docs/images/setup.mp4

Set Shell bash
Set FontSize 18
Set Width 1200
Set Height 720
Set Padding 24
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"

Hide
Type "export HOME=/home/maintainer PS1='$ ' && mkdir -p $HOME/my-app/.git && cd $HOME/my-app && echo '[remote origin]' > .git/config && echo 'url = https://github.com/octocat/my-app.git' >> .git/config && head -c 2600 /dev/urandom > release.jks && clear"
Enter
Sleep 500ms
Show

Type@25ms "# 1. Each maintainer creates their identity once, protected by a passphrase."
Enter
Sleep 1500ms
Type "placet keygen"
Enter
Wait+Screen /[Pp]assphrase/
Sleep 800ms
Type "correct horse battery staple"
Enter
Sleep 800ms
Type "correct horse battery staple"
Enter
Wait /\$$/
Sleep 2500ms
Hide
Type "clear"
Enter
Show
Type@25ms "# The public keys (post-quantum, so they are long) go to the other maintainers."
Enter
Sleep 1500ms
Type "placet recipient | cut -c1-72"
Enter
Wait /\$$/
Sleep 3s
Hide
Type "clear"
Enter
Show

Type@25ms "# 2. In the repository: start the maintainers list, with you in it."
Enter
Type@25ms "#    (no gh login on this machine, so name your GitHub login)"
Enter
Sleep 1500ms
Type "placet init --login octocat"
Enter
Wait /\$$/
Sleep 5s
Hide
Type "clear"
Enter
Show

Type@25ms "# 3. Add the release secrets: from a file, or typed in without echo."
Enter
Sleep 1500ms
Type "placet vault add android-keystore --file release.jks"
Enter
Wait+Screen /[Pp]assphrase/
Sleep 800ms
Type "correct horse battery staple"
Enter
Wait /\$$/
Sleep 2s

Type "placet vault add android-keystore-password"
Enter
Wait+Screen /Secret value:/
Sleep 800ms
Type "not-a-real-password"
Enter
Wait+Screen /Repeat/
Sleep 800ms
Type "not-a-real-password"
Enter
Wait+Line /Passphrase for/
Sleep 800ms
Type "correct horse battery staple"
Enter
Wait /\$$/
Sleep 2500ms

Type@25ms "# 4. Check: every secret decrypts, and who signed it. Values are never shown."
Enter
Sleep 1500ms
Type "placet vault list"
Enter
Wait /\$$/
Sleep 1500ms
Type "placet vault verify"
Enter
Wait+Screen /[Pp]assphrase/
Sleep 800ms
Type "correct horse battery staple"
Enter
Wait /\$$/
Sleep 2s
Type@25ms "# Commit .placet/ through a pull request: it holds only ciphertext and public keys."
Enter
Sleep 5s
