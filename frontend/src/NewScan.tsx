import { type DragEvent, type FormEvent, useEffect, useRef, useState } from 'react'
import type { Backend } from './api'

interface Props {
  backend: Backend
  onDone(id: string): Promise<void>
  /** When given, the form opens as a dialog. */
  onClose?(): void
}

const isTerraform = (file: File) => /\.(tf|tfvars|zip)$/i.test(file.name)

export function NewScan({ backend, onDone, onClose }: Props) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    if (onClose) dialog.current?.showModal()
  }, [onClose])

  const body = backend.demo ? <RunLocally /> : <UploadForm backend={backend} onDone={onDone} />
  if (!onClose) return body
  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="new-scan">
      <div className="dialog-head">
        <h2 id="new-scan">{backend.demo ? 'Scan your own code' : 'New scan'}</h2>
        <button onClick={onClose}>Close</button>
      </div>
      {body}
    </dialog>
  )
}

function RunLocally() {
  return (
    <div className="local">
      <p>
        This public demo shows results for two sample configurations. Your own files are scanned on your computer, so
        they never leave it. With Docker installed, run this in the project folder:
      </p>
      <pre>
        <code>docker compose up --build</code>
      </pre>
      <p>
        Then open <code>http://localhost:8000</code>.
      </p>
    </div>
  )
}

function UploadForm({ backend, onDone }: Pick<Props, 'backend' | 'onDone'>) {
  const [files, setFiles] = useState<File[]>([])
  const [code, setCode] = useState('')
  const [name, setName] = useState('')
  const [pasting, setPasting] = useState(false)
  const [over, setOver] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const choose = (list: FileList | null) => {
    const all = [...(list ?? [])]
    const usable = all.filter(isTerraform)
    setFiles(usable)
    setError(all.length && !usable.length ? 'Choose .tf or .tfvars files, or a .zip that contains them.' : '')
    const folder = usable[0]?.webkitRelativePath.split('/')[0]
    if (usable[0] && !name) setName(folder || usable[0].name.replace(/\.\w+$/, ''))
  }
  const run = async (scan: () => Promise<{ id: string }>) => {
    setBusy(true)
    setError('')
    try {
      await onDone((await scan()).id)
    } catch (problem) {
      setError((problem as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    const chosen = pasting ? [new File([code], 'main.tf')] : files
    void run(() => backend.upload(chosen, name))
  }
  const drop = (event: DragEvent) => {
    event.preventDefault()
    setOver(false)
    choose(event.dataTransfer.files)
  }
  const ready = pasting ? code.trim() !== '' : files.length > 0

  return (
    <form className="upload" onSubmit={submit}>
      <div className="switch">
        <button type="button" aria-pressed={!pasting} onClick={() => setPasting(false)}>
          Upload files
        </button>
        <button type="button" aria-pressed={pasting} onClick={() => setPasting(true)}>
          Paste code
        </button>
      </div>
      {pasting ? (
        <textarea
          id="code"
          aria-label="Terraform code"
          rows={12}
          spellCheck={false}
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder={'resource "aws_s3_bucket" "example" {\n  bucket = "my-bucket"\n}'}
        />
      ) : (
        <div
          className={over ? 'drop over' : 'drop'}
          onDragOver={(e) => {
            e.preventDefault()
            setOver(true)
          }}
          onDragLeave={() => setOver(false)}
          onDrop={drop}
        >
          <p>{files.length ? summary(files) : 'Drop .tf files or a .zip here'}</p>
          <div className="row">
            <label className="button">
              Choose files
              <input id="files" type="file" multiple accept=".tf,.tfvars,.zip" onChange={(e) => choose(e.target.files)} />
            </label>
            <label className="button">
              Choose folder
              <input
                id="folder"
                type="file"
                multiple
                ref={(input) => input?.setAttribute('webkitdirectory', '')}
                onChange={(e) => choose(e.target.files)}
              />
            </label>
          </div>
        </div>
      )}
      <label className="field">
        Name for this scan
        <input id="name" value={name} maxLength={80} onChange={(e) => setName(e.target.value)} />
      </label>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <div className="row">
        <button className="primary" disabled={!ready || busy}>
          {busy ? 'Scanning…' : 'Scan'}
        </button>
        <span className="quiet">or try a sample:</span>
        <button type="button" disabled={busy} onClick={() => void run(() => backend.scanSample('insecure'))}>
          With problems
        </button>
        <button type="button" disabled={busy} onClick={() => void run(() => backend.scanSample('secure'))}>
          Fixed
        </button>
      </div>
      <p className="quiet small">Files are scanned and stored on this computer. Nothing is sent anywhere else.</p>
    </form>
  )
}

function summary(files: File[]): string {
  const names = files.slice(0, 4).map((f) => f.name)
  const more = files.length - names.length
  return names.join(', ') + (more > 0 ? ` and ${more} more` : '')
}
