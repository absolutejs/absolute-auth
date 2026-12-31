const QUOTE = '"';

type Reading = {
	cell: string;
	quoted: boolean;
	row: string[];
	rows: string[][];
};

const endCell = (state: Reading) => {
	state.row.push(state.cell);
	state.cell = '';
};
const endRow = (state: Reading) => {
	endCell(state);
	// An empty line is a row with one empty cell.
	if (state.row.length > 1 || state.row[0] !== '') state.rows.push(state.row);
	state.row = [];
};

/** Take in one character, and say how many it used up. */
const take = (state: Reading, char: string, next?: string) => {
	if (state.quoted && char === QUOTE && next === QUOTE) {
		state.cell += QUOTE;

		return 2;
	}
	if (char === QUOTE && (state.quoted || state.cell === ''))
		state.quoted = !state.quoted;
	else if (state.quoted) state.cell += char;
	else if (char === ',') endCell(state);
	else if (char === '\n') endRow(state);
	else if (char !== '\r') state.cell += char;

	return 1;
};

const named = (head: string[], row: string[]) => {
	const record: Record<string, unknown> = Object.fromEntries(
		head.map((name, column) => [name.trim(), row[column] ?? ''])
	);

	return record;
};

/** Rows of a CSV file as records named by its first row. Cells may hold commas, quotes and
 *  line breaks when quoted. */
export const readCsv = (text: string) => {
	const state: Reading = { cell: '', quoted: false, row: [], rows: [] };
	for (let index = 0; index < text.length; )
		index += take(state, text.charAt(index), text[index + 1]);
	if (state.quoted) throw new Error('The file ends inside a quoted cell');
	endRow(state);
	const [head = [], ...rows] = state.rows;

	return rows.map((row) => named(head, row));
};
