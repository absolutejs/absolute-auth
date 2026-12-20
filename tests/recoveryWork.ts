// Delivery assertions must observe completion independently of the public response.
export const recoveryWork = () => {
	const tasks: Promise<void>[] = [];
	const delivery = {
		waitUntil: (task: Promise<void>) => {
			tasks.push(task);
		}
	};
	const drain = async () => {
		await Promise.all(tasks.splice(0));
	};

	return { delivery, drain };
};
