// Copyright (c) Cratis. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

// Specifies the login URL the selection page builds for one provider. The forwarding of `login_hint` and
// `select_account` is the whole point of the hand-off: a hint that the page drops leaves the provider free to
// return whichever account is its current default, which is the silent wrong-account sign-in this exists to stop.
//
// Runs on Node's own test runner, so it needs nothing installed:
//   node --test Source/Web/specs/loginUrl.spec.ts

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildLoginUrl } from '../src/loginUrl.ts';

const parametersOf = (url: string) => {
    const separator = url.indexOf('?');
    assert.notStrictEqual(separator, -1, `expected a query string in '${url}'`);
    return new URLSearchParams(url.slice(separator + 1));
};

describe('when the selection page carries no hints', () => {
    const url = buildLoginUrl('/.cratis/login/Google', {});

    it('should ask for the provider plainly', () => assert.strictEqual(url, '/.cratis/login/Google'));
    it('should append no empty query string', () => assert.ok(!url.includes('?')));
});

describe('when the selection page carries a login hint', () => {
    const parameters = parametersOf(buildLoginUrl('/.cratis/login/Google', {
        returnUrl: '/dashboard',
        loginHint: 'person@example.com'
    }));

    it('should forward the hint the provider understands', () => assert.strictEqual(parameters.get('login_hint'), 'person@example.com'));
    it('should keep the return url', () => assert.strictEqual(parameters.get('returnUrl'), '/dashboard'));
    it('should not ask for the chooser on its own', () => assert.strictEqual(parameters.get('select_account'), null));
});

describe('when the hint holds characters a query string reserves', () => {
    const url = buildLoginUrl('/.cratis/login/Google', { loginHint: 'first+second@example.com' });

    it('should escape them rather than split the parameter', () => assert.ok(url.includes('login_hint=first%2Bsecond%40example.com')));
    it('should still read back as the hint it was given', () => assert.strictEqual(parametersOf(url).get('login_hint'), 'first+second@example.com'));
});

describe('when the chooser is asked for', () => {
    const parameters = parametersOf(buildLoginUrl('/.cratis/login/Google', {
        loginHint: 'person@example.com',
        selectAccount: true
    }));

    it('should ask the provider to show its chooser', () => assert.strictEqual(parameters.get('select_account'), '1'));
    it('should still steer it towards the expected account', () => assert.strictEqual(parameters.get('login_hint'), 'person@example.com'));
});

describe('when no hint is available', () => {
    const absent = parametersOf(buildLoginUrl('/.cratis/login/Google', { returnUrl: '/', loginHint: null }));
    const empty = parametersOf(buildLoginUrl('/.cratis/login/Google', { returnUrl: '/', loginHint: '' }));

    it('should leave an absent hint out', () => assert.ok(!absent.has('login_hint')));
    it('should leave an empty hint out rather than send a blank one', () => assert.ok(!empty.has('login_hint')));
});

describe('when a fresh authentication is required', () => {
    const defaulted = parametersOf(buildLoginUrl('/.cratis/login/Google', { returnUrl: '/', fresh: true }));
    const named = parametersOf(buildLoginUrl('/.cratis/login/Google', { returnUrl: '/', fresh: true, maxAge: '60' }));
    const withHint = parametersOf(buildLoginUrl('/.cratis/login/Google', { fresh: true, loginHint: 'person@example.com' }));

    it('should ask for a fresh sign-in', () => assert.strictEqual(defaulted.get('fresh'), '1'));
    it('should default the age the sign-in may have', () => assert.strictEqual(defaulted.get('maxAge'), '300'));
    it('should keep a named age', () => assert.strictEqual(named.get('maxAge'), '60'));
    it('should carry the hint alongside it', () => assert.strictEqual(withHint.get('login_hint'), 'person@example.com'));
});

describe('when nothing but a return url is carried', () => {
    const parameters = parametersOf(buildLoginUrl('/.cratis/login/Google', { returnUrl: '/dashboard' }));

    it('should carry it', () => assert.strictEqual(parameters.get('returnUrl'), '/dashboard'));
    it('should not ask for a fresh sign-in', () => assert.ok(!parameters.has('fresh')));
    it('should name no age', () => assert.ok(!parameters.has('maxAge')));
});
