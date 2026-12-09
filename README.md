# MP2.2

Security flaw #1:
Found an issue with how the cookies are stored. When a user signs in, they're given a unique cookie that can be used to keep accessing the page. When the user signs out, their current cookie is used to close out the session. This presents an issue when the user never logs out, the cookie is never cleared. If this cookie were to be intercepted, it would be usable as long as someone does not sign out.

If the stored cookie is cleared in the local browser of the user while still logged in the session cookie will not close out. When the user logs in again, they are given a new cookie. This creates a case where a malicious actor could intercept a cookie and have indefinite access. The admin can manually close out all sessions to prevent this issue, but this is not be a good solution.

Final note: the cookies are sent as plain text. This means that a cookie could easily be grabbed with a MITM attack.
