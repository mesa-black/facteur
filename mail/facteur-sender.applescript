-- A script for an Apple Mail rule: Facteur reads the headers of each message
-- and the message turns red when its sender claims a brand its address is not
-- (the name says Ameli, the domain says something else), or when its address
-- is forged. Nothing leaves the Mac: Facteur reads the headers and nothing
-- else, and fetches nothing.
--
-- `make mail` installs it with Facteur. Then, in Mail: Settings › Rules › Add
-- Rule, "Every Message", perform "Run AppleScript" facteur-sender. To check a
-- message already received: select it, Message › Apply Rules.

using terms from application "Mail"
	on perform mail action with messages theMessages for rule theRule
		-- The shell runs here, outside "tell Mail": inside, Mail would run it
		-- in its sandbox, which may not start Facteur.
		repeat with m in theMessages
			-- Mail translates header names ("De:" for "From:" in French), so
			-- the sender comes from its own property, on top.
			tell application "Mail" to set theHeaders to "From: " & (sender of m) & linefeed & (all headers of m)
			-- Facteur's verdicts on the fake ones, and its errors, go to
			-- ~/Library/Logs/facteur-sender.log; nothing for the others.
			set verdict to do shell script "PATH=\"$HOME/.local/bin:/usr/local/bin:/opt/homebrew/bin:$PATH\"; log=\"$HOME/Library/Logs/facteur-sender.log\"; out=$(printf '%s' " & quoted form of theHeaders & " | facteur sender - 2>&1); s=$?; [ $s = 0 ] || printf '%s  exit %s\\n%s\\n' \"$(date '+%F %T')\" $s \"$out\" >> \"$log\"; echo $s"
			if verdict is "1" then
				-- The sender is not who it says.
				tell application "Mail" to set background color of m to red
			end if
		end repeat
	end perform mail action with messages
end using terms from
