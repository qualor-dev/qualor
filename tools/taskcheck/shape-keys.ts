/**
 * Plan TC-6 Task 5: the live checks of the four task sources compare the keys of a real answer with
 * those of the shape file TC-3 recorded. Only keys are looked at, never values, so a failure names
 * paths and prints nothing of the answer.
 */

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The key paths of `shape` that `answer` lacks (`a.b`, `list[].c`): an empty list when the answer's
 * keys are a superset. An array is compared through its first element; an empty array in either
 * says nothing about its elements. A path in `skip` is not looked into (its own key must exist).
 */
export function missingKeys(
  shape: unknown,
  answer: unknown,
  skip: ReadonlySet<string> = new Set(),
  path = '',
): string[] {
  if (Array.isArray(shape)) return missingInArray(shape as unknown[], answer, skip, path);
  if (!isObject(shape)) return [];
  if (!isObject(answer)) return [path === '' ? '(object)' : path];
  return missingInObject(shape, answer, skip, path);
}

function missingInArray(
  shape: readonly unknown[],
  answer: unknown,
  skip: ReadonlySet<string>,
  path: string,
): string[] {
  if (!Array.isArray(answer)) return [path === '' ? '(array)' : path];
  const [first] = shape;
  const [real] = answer as unknown[];
  if (first === undefined || real === undefined) return [];
  return missingKeys(first, real, skip, `${path}[]`);
}

function missingInObject(
  shape: Record<string, unknown>,
  answer: Record<string, unknown>,
  skip: ReadonlySet<string>,
  path: string,
): string[] {
  const missing: string[] = [];
  for (const key of Object.keys(shape)) {
    const here = path === '' ? key : `${path}.${key}`;
    if (!(key in answer)) missing.push(here);
    else if (!skip.has(here)) missing.push(...missingKeys(shape[key], answer[key], skip, here));
  }
  return missing;
}
