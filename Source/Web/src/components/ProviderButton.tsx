import type { OidcProvider } from '../types';
import { buildLoginUrl } from '../loginUrl';

interface ProviderButtonProps {
    provider: OidcProvider;
    returnUrl: string;
    fresh?: boolean;
    maxAge?: string;
    loginHint?: string | null;
    selectAccount?: boolean;
}

export const ProviderButton = ({ provider, returnUrl, fresh, maxAge = '300', loginHint, selectAccount }: ProviderButtonProps) => (
    <a href={buildLoginUrl(provider.loginUrl, { returnUrl, fresh, maxAge, loginHint, selectAccount })} className="provider-btn">
        Sign in with {provider.name}
    </a>
);
