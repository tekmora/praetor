// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2
import { DEFAULT_TIMEOUT_MS } from './load.ts';

export interface RunnerAction {
	runner: string;
	action: string;
	title: string;
	sha256: string;
}

export interface Preview extends RunnerAction {
	id: string;
	state: string;
	phase: string;
	canApply: boolean;
	output: string;
	status: string;
}

/** Narrow an untrusted JSON value to a record before inspecting its fields. */
function object(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Read or submit JSON through the same-origin action service under a bounded deadline. */
async function request(path: string, body?: unknown): Promise<unknown> {
	const response = await fetch(`/api/v1/${path}`, {
		method: body === undefined ? 'GET' : 'POST',
		credentials: 'same-origin',
		mode: 'same-origin',
		redirect: 'manual',
		cache: 'no-store',
		headers:
			body === undefined
				? { Accept: 'application/json' }
				: { Accept: 'application/json', 'Content-Type': 'application/json' },
		body: body === undefined ? undefined : JSON.stringify(body),
		signal: AbortSignal.timeout(DEFAULT_TIMEOUT_MS)
	});
	checkResponse(response);
	return response.json();
}

/** Distinguish sign-in, missing-service and invalid-response errors before decoding a body. */
function checkResponse(response: Response) {
	if (response.status === 401 || response.status === 403 || response.type === 'opaqueredirect')
		throw new Error('Sign in with an operator account to access runner actions.');
	if (response.status === 404) throw new Error('Runner actions are unavailable on this console.');
	if (!response.ok) throw new Error(`The runner service returned HTTP ${response.status}.`);
	if (response.headers.get('content-type')?.split(';')[0] !== 'application/json')
		throw new Error('The runner service did not return JSON.');
}

/** Accept only an explicit empty input declaration from the runner manifest. */
function noInputs(inputs: unknown): boolean {
	return inputs === null || (object(inputs) && Object.keys(inputs).length === 0);
}

/** Accept only a manifest declaration with no destinations for sealed inputs. */
function noSecretTargets(targets: unknown): boolean {
	return targets === null || (Array.isArray(targets) && targets.length === 0);
}

/** Expose an action only when its digest is valid and the browser can supply every input. */
function manifestAction(runner: string, action: string, spec: unknown): RunnerAction[] {
	if (!object(spec) || typeof spec.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(spec.sha256))
		return [];
	if (!noInputs(spec.inputs) || !noSecretTargets(spec.secret_targets)) return [];
	return [
		{
			runner,
			action,
			sha256: spec.sha256,
			title: typeof spec.title === 'string' && spec.title ? spec.title : action
		}
	];
}

/** Read actions from an accepted runner whose manifest identifies the same runner. */
function runnerActions(runner: unknown): RunnerAction[] {
	if (!object(runner) || runner.accepted !== true || typeof runner.name !== 'string') return [];
	const { name, manifest } = runner;
	if (!object(manifest) || manifest.runner !== name || !object(manifest.actions)) return [];
	return Object.entries(manifest.actions).flatMap(([action, spec]) =>
		manifestAction(name, action, spec)
	);
}

/** Discover actions that an operator can preview without entering arguments or secrets. */
export async function listActions(): Promise<RunnerAction[]> {
	const runners = await request('runners');
	if (!Array.isArray(runners)) throw new Error('The runner directory is invalid.');
	return runners.flatMap(runnerActions);
}

/** Validate the service request identifier before using it as a resource path. */
function isRequestId(id: unknown): id is string {
	return typeof id === 'string' && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(id);
}

/** Bind a response to the expected runner, action, manifest digest and optional request ID. */
function sameRecord(data: Record<string, unknown>, action: RunnerAction, id?: string): boolean {
	return (
		(id === undefined || data.id === id) &&
		data.runner === action.runner &&
		data.action === action.action &&
		data.sha256 === action.sha256
	);
}

/** Extract the runner output and require both a successful status and a zero exit code. */
function resultView(result: unknown) {
	if (!object(result)) return { success: false, output: '', status: '' };
	return {
		success: result.status === 'ok' && result.exit_code === 0,
		output: typeof result.output_tail === 'string' ? result.output_tail : '',
		status: typeof result.status === 'string' ? result.status : ''
	};
}

/** Validate the service response and select the result for the current request phase. */
function preview(data: unknown, action: RunnerAction, id?: string): Preview {
	if (!object(data) || !isRequestId(data.id) || !sameRecord(data, action, id))
		throw new Error('The runner returned a different or invalid request.');
	if ((data.phase !== 'dry-run' && data.phase !== 'apply') || typeof data.state !== 'string')
		throw new Error('The runner returned an invalid state.');
	const result = resultView(
		data.phase === 'dry-run' || data.state === 'awaiting-confirm'
			? data.dry_run_result
			: data.apply_result
	);
	return {
		...action,
		id: data.id,
		phase: data.phase,
		state: data.state,
		canApply: data.state === 'dry-run-done' && result.success,
		output: result.output,
		status: result.status
	};
}

/** Create a dry-run request and verify its response against the selected manifest action. */
export async function queuePreview(action: RunnerAction): Promise<Preview> {
	return preview(
		await request('requests', {
			runner: action.runner,
			action: action.action,
			inputs: {},
			sealed: {}
		}),
		action
	);
}

/** Reload one request and verify that the service returned the same action and request ID. */
export async function refreshPreview(current: Preview): Promise<Preview> {
	return preview(await request(`requests/${encodeURIComponent(current.id)}`), current, current.id);
}

/** Decode unpadded base64url fields from the service for the WebAuthn browser API. */
function bytes(encoded: string): ArrayBuffer {
	return Uint8Array.from(atob(encoded.replaceAll('-', '+').replaceAll('_', '/')), (c) =>
		c.charCodeAt(0)
	).buffer;
}

/** Serialize binary credential fields using the unpadded base64url format the service expects. */
function encode(buffer: ArrayBuffer): string {
	return btoa(Array.from(new Uint8Array(buffer), (b) => String.fromCharCode(b)).join(''))
		.replaceAll('+', '-')
		.replaceAll('/', '_')
		.replace(/=+$/, '');
}

/** Bind the assertion challenge to this console host, request and enrolled credentials. */
function passkeyOptions(challenge: unknown, id: string): PublicKeyCredentialRequestOptions {
	if (
		!object(challenge) ||
		challenge.id !== id ||
		typeof challenge.challenge !== 'string' ||
		challenge.rp_id !== location.hostname ||
		!Array.isArray(challenge.credential_ids) ||
		!challenge.credential_ids.every((id) => typeof id === 'string')
	)
		throw new Error('The runner service returned an invalid passkey request.');
	if (!challenge.credential_ids.length)
		throw new Error('An enrolled operator passkey is required.');
	return {
		challenge: bytes(challenge.challenge),
		rpId: location.hostname,
		timeout: 60000,
		userVerification: 'required',
		allowCredentials: challenge.credential_ids.map((id: string) => ({
			type: 'public-key',
			id: bytes(id)
		}))
	};
}

/** Request a passkey assertion for a successful preview and submit it for server verification. */
export async function confirmAction(current: Preview): Promise<Preview> {
	if (!current.canApply && current.state !== 'awaiting-confirm')
		throw new Error('Refresh the successful preview before applying.');
	if (!navigator.credentials || !window.isSecureContext)
		throw new Error('A secure browser with passkey support is required.');
	const path = `requests/${encodeURIComponent(current.id)}`;
	const challenge = await request(`${path}/prepare-apply`, {});
	const credential = await navigator.credentials.get({
		publicKey: passkeyOptions(challenge, current.id)
	});
	if (
		!(credential instanceof PublicKeyCredential) ||
		!(credential.response instanceof AuthenticatorAssertionResponse)
	)
		throw new Error('Passkey confirmation was cancelled.');
	const assertion = {
		id: credential.id,
		rawId: encode(credential.rawId),
		type: credential.type,
		response: {
			clientDataJSON: encode(credential.response.clientDataJSON),
			authenticatorData: encode(credential.response.authenticatorData),
			signature: encode(credential.response.signature)
		}
	};
	return preview(await request(`${path}/confirm`, { assertion }), current, current.id);
}

/** Validate the registration challenge and require user verification for the new credential. */
function registrationOptions(challenge: unknown): PublicKeyCredentialCreationOptions {
	if (
		!object(challenge) ||
		challenge.rp_id !== location.hostname ||
		typeof challenge.challenge !== 'string' ||
		typeof challenge.user_id !== 'string' ||
		typeof challenge.user_name !== 'string'
	)
		throw new Error('The service returned invalid passkey registration options.');
	return {
		challenge: bytes(challenge.challenge),
		rp: { name: 'Praetor console', id: location.hostname },
		user: {
			name: challenge.user_name,
			displayName: challenge.user_name,
			id: bytes(challenge.user_id)
		},
		pubKeyCredParams: [
			{ type: 'public-key', alg: -7 },
			{ type: 'public-key', alg: -8 }
		],
		authenticatorSelection: { userVerification: 'required' },
		attestation: 'none',
		timeout: 60000
	};
}

/** Register a browser credential and return the fingerprint confirmed by the service. */
export async function registerPasskey(): Promise<string> {
	if (!window.isSecureContext || !navigator.credentials)
		throw new Error('A secure browser with passkey support is required.');
	const publicKey = registrationOptions(await request('passkeys/challenge', {}));
	const credential = await navigator.credentials.create({ publicKey });
	if (
		!(credential instanceof PublicKeyCredential) ||
		!(credential.response instanceof AuthenticatorAttestationResponse)
	)
		throw new Error('Passkey registration was cancelled.');
	const receipt = await request('passkeys', {
		id: credential.id,
		client_data_json: encode(credential.response.clientDataJSON),
		authenticator_data: encode(credential.response.getAuthenticatorData())
	});
	if (!object(receipt) || receipt.id !== credential.id || typeof receipt.fingerprint !== 'string')
		throw new Error('The service did not confirm the registered passkey.');
	return receipt.fingerprint;
}

export interface RecentRequest {
	id: string;
	runner: string;
	action: string;
	phase: string;
	state: string;
	status: string;
}

/** Read and validate the twenty most recent request summaries for the history view. */
export async function listRecentRequests(): Promise<RecentRequest[]> {
	const records = await request('requests');
	if (!Array.isArray(records)) throw new Error('The request history is invalid.');
	return records.slice(0, 20).map((record) => {
		if (!object(record)) throw new Error('The request history contains an invalid entry.');
		const { id, runner, action, phase, state, status = '' } = record;
		if (
			!isRequestId(id) ||
			typeof runner !== 'string' ||
			typeof action !== 'string' ||
			typeof phase !== 'string' ||
			typeof state !== 'string' ||
			typeof status !== 'string'
		)
			throw new Error('The request history contains an invalid entry.');
		return { id, runner, action, phase, state, status };
	});
}
