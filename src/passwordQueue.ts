/* Hashing a password is slow on purpose and runs on the threads that also sign and check
 * tokens. Without a limit, a burst of sign-ins holds every thread and everyone else's
 * requests wait behind them. One thread is always left free. */
const LIMIT = Math.max(1, (globalThis.navigator?.hardwareConcurrency ?? 2) - 1);
const waiting: (() => void)[] = [];
let running = 0;

const enter = () => {
	if (running < LIMIT) {
		running += 1;

		return Promise.resolve();
	}

	return new Promise<void>((resolve) => {
		waiting.push(resolve);
	});
};

/* Hand the place straight to the next in line, so a newcomer cannot take it first. */
const leave = () => {
	const next = waiting.shift();
	if (next === undefined) running -= 1;
	else next();
};

export const withPasswordThread = async <Result>(
	work: () => Promise<Result>
) => {
	await enter();
	try {
		return await work();
	} finally {
		leave();
	}
};
