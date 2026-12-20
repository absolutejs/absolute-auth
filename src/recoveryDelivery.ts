export type RecoveryOperation = 'magic_link' | 'password_reset';

export type RecoveryDelivery = {
	/** Called synchronously with a handled promise. Register it with the host
	 * runtime for request-scoped execution or track it for graceful shutdown. */
	waitUntil?: (work: Promise<void>) => void;
	/** Receives no address, token or raw provider error. */
	onFailure?: (operation: RecoveryOperation) => void | Promise<void>;
};

const reportFailure = async (
	operation: RecoveryOperation,
	options?: RecoveryDelivery
) => {
	if (!options?.onFailure) {
		console.error('[auth] recovery delivery failed', operation);

		return;
	}
	try {
		await options.onFailure(operation);
	} catch {
		// A monitoring outage must not expose the original error.
		console.error('[auth] recovery delivery failed', operation);
	}
};

// Even synchronous account lookups and mail hooks start on a later event-loop
// turn. Never await account-dependent work in the public request handler.
export const deferRecovery = (
	operation: RecoveryOperation,
	options: RecoveryDelivery | undefined,
	deliver: () => Promise<void>
) => {
	const start = Promise.withResolvers<void>();
	const work = start.promise
		.then(deliver)
		.catch(() => reportFailure(operation, options));
	setTimeout(() => start.resolve(), 0);
	try {
		options?.waitUntil?.(work);
	} catch {
		console.error('[auth] could not register recovery work', operation);
	}
};
