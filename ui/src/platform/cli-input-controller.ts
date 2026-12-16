export interface CliInputControllerOptions {
  input: HTMLInputElement;
  output: HTMLElement | null;
  execute: () => void;
  maxHistory?: number;
}

export interface CliInputController {
  recordCommand(command: string): void;
  dispose(): void;
}

const CLI_COMMANDS = [
  'ascii', 'attr', 'backup', 'binary', 'call', 'cd', 'checksum', 'chmod',
  'clear', 'close', 'copyid', 'cp', 'echo', 'edit', 'etag', 'exit', 'find',
  'get', 'help', 'keepuptodate', 'lcd', 'lls', 'lmkdir', 'ln', 'lock',
  'lpwd', 'ls', 'mkdir', 'mv', 'open', 'option', 'presets', 'property',
  'put', 'pwd', 'rm', 'rmdir', 'rmsession', 'rmspreset', 'savepreset',
  'savesession', 'session', 'sessions', 'show', 'stat', 'synchronize',
  'terminal', 'unlock', 'versions',
] as const;

/** Own CLI history, command completion, and key handling for the shared console. */
export function createCliInputController({
  input,
  output,
  execute,
  maxHistory = 200,
}: CliInputControllerOptions): CliInputController {
  const history: string[] = [];
  let historyIndex = -1;
  let draftInput = '';

  const onKeyDown = (event: KeyboardEvent): void => {
    if (event.key === 'Enter') {
      event.preventDefault();
      execute();
      return;
    }

    if (event.key === 'ArrowUp') {
      if (!history.length) return;
      event.preventDefault();
      if (historyIndex < 0) {
        draftInput = input.value;
        historyIndex = history.length - 1;
      } else if (historyIndex > 0) {
        historyIndex--;
      }
      input.value = history[historyIndex] || '';
      return;
    }

    if (event.key === 'ArrowDown') {
      if (historyIndex < 0) return;
      event.preventDefault();
      if (historyIndex < history.length - 1) {
        historyIndex++;
        input.value = history[historyIndex] || '';
      } else {
        historyIndex = -1;
        input.value = draftInput;
      }
      return;
    }

    if (event.key !== 'Tab') return;
    const trimmedLeft = input.value.replace(/^\s+/, '');
    if (trimmedLeft.includes(' ')) return;
    event.preventDefault();
    const prefix = trimmedLeft.toLowerCase();
    const matches = CLI_COMMANDS.filter(command => command.startsWith(prefix));
    if (matches.length === 1) {
      input.value = matches[0] + ' ';
    } else if (matches.length > 1 && output) {
      output.textContent += '\n' + matches.join('  ') + '\n';
      output.scrollTop = output.scrollHeight;
    }
  };

  input.addEventListener('keydown', onKeyDown);
  let disposed = false;
  return {
    recordCommand(command: string): void {
      if (!history.length || history[history.length - 1] !== command) {
        history.push(command);
        if (history.length > maxHistory) history.shift();
      }
      historyIndex = -1;
      draftInput = '';
    },
    dispose(): void {
      if (disposed) return;
      disposed = true;
      input.removeEventListener('keydown', onKeyDown);
    },
  };
}
