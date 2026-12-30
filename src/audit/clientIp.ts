import { AsyncLocalStorage } from 'node:async_hooks';

// Most hooks that record an event never see the request, so its address travels beside it.
const clientIps = new AsyncLocalStorage<string | undefined>();

export const currentClientIp = () => clientIps.getStore();

/** Answer one request with the address its proxy named within reach of every event. */
export const withClientIp = <Result>(
	request: Request,
	header: string,
	answer: () => Result
) => clientIps.run(request.headers.get(header)?.trim() || undefined, answer);
