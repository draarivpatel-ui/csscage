export class CssCageError extends Error {
  constructor(code, message, details) {
    super(message || code);
    this.name = 'CssCageError';
    this.code = code;
    if (details && typeof details === 'object') {
      for (const key of Object.keys(details)) {
        if (key !== 'code' && key !== 'message' && key !== 'name') this[key] = details[key];
      }
    }
  }

  toJSON() {
    const result = {
      name: this.name,
      code: this.code,
      message: this.message
    };
    for (const key of Object.keys(this)) {
      if (!(key in result) && key !== 'findings' && key !== 'stats') result[key] = this[key];
    }
    return result;
  }
}

export function csscageIsError(value) {
  return value instanceof CssCageError || Boolean(value && value.name === 'CssCageError' && typeof value.code === 'string');
}
