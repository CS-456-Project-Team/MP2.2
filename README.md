# MP2.2

Security flaw #1:
Found an issue with how the cookies are stored. When a user signs in, they're given a unique cookie that can be used to keep accessing the page. When the user signs out, their current cookie is used to close out the session. This presents an issue when the user never logs out, the cookie is never cleared. If this cookie were to be intercepted, it would be usable as long as someone does not sign out.

If the stored cookie is cleared in the local browser of the user prior to them logging off, the session cookie continues to exist. This creates another issue where a cookie may never degrade, allowing someone to have continuous access, even if users do occasionally hit the sign out button. The admin can manually close out all sessions to prevent this issue, but this is not be a good solution.

