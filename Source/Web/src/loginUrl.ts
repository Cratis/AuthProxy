/**
 * Builds the login URL of one provider from the parameters the selection page was reached with.
 *
 * Every hint is forwarded, never interpreted: `login_hint` only steers the identity provider's own account
 * selection and `select_account` only asks it to show its chooser. AuthProxy refuses a malformed hint with a
 * 400, so nothing is sanitised here beyond leaving an absent value out.
 */
export interface LoginUrlHints {
    returnUrl?: string;
    fresh?: boolean;
    maxAge?: string;
    loginHint?: string | null;
    selectAccount?: boolean;
}

export const buildLoginUrl = (loginUrl: string, hints: LoginUrlHints): string => {
    const query = new URLSearchParams();
    if (hints.returnUrl) {
        query.set('returnUrl', hints.returnUrl);
    }
    if (hints.fresh) {
        query.set('fresh', '1');
        query.set('maxAge', hints.maxAge ?? '300');
    }
    if (hints.loginHint) {
        query.set('login_hint', hints.loginHint);
    }
    if (hints.selectAccount) {
        query.set('select_account', '1');
    }

    const serialized = query.toString();
    return serialized ? `${loginUrl}?${serialized}` : loginUrl;
};
