const TOKEN = /qlr_(pat|prj|org|oat|ort|oac)_[0-9A-Za-z]+/g;
const BEARER = /\bBearer\s+[^\s"'\\]+/gi;

/** E15: everything written to the output channel passes through here. */
export function redactSecrets(text: string): string {
  return text.replace(TOKEN, 'qlr_$1_***').replace(BEARER, 'Bearer ***');
}
