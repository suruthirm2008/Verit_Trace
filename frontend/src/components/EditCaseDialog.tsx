import { useEffect, useState, type FormEvent } from 'react';
import { Loader2, Save } from 'lucide-react';
import { ModalDialog } from './ModalDialog';
import type { CaseUpdatePayload, InvestigationCase } from '../types/api';

interface EditCaseDialogProps {
  targetCase: InvestigationCase | null;
  submitting: boolean;
  onClose: () => void;
  onSave: (caseId: string, payload: CaseUpdatePayload) => Promise<void>;
}

interface FormErrors {
  title?: string;
  description?: string;
  investigation_scope?: string;
  source_information?: string;
}

export function EditCaseDialog({ targetCase, submitting, onClose, onSave }: EditCaseDialogProps) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [scope, setScope] = useState('');
  const [source, setSource] = useState('');
  const [status, setStatus] = useState<'active' | 'closed'>('active');
  const [errors, setErrors] = useState<FormErrors>({});

  useEffect(() => {
    if (targetCase) {
      setTitle(targetCase.title);
      setDescription(targetCase.description);
      setScope(targetCase.investigation_scope);
      setSource(targetCase.source_information);
      setStatus(targetCase.status === 'closed' ? 'closed' : 'active');
      setErrors({});
    }
  }, [targetCase]);

  const validate = (): FormErrors => {
    const next: FormErrors = {};
    if (title.trim().length < 3) next.title = 'Enter a case title of at least 3 characters.';
    if (description.trim().length < 10)
      next.description = 'Enter a description of at least 10 characters.';
    if (scope.trim().length < 5)
      next.investigation_scope = 'Describe the investigation scope (at least 5 characters).';
    if (source.trim().length < 3)
      next.source_information = 'Specify source information (at least 3 characters).';
    return next;
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!targetCase) return;
    const validation = validate();
    if (Object.keys(validation).length > 0) {
      setErrors(validation);
      return;
    }
    const payload: CaseUpdatePayload = {
      title: title.trim(),
      description: description.trim(),
      investigation_scope: scope.trim(),
      source_information: source.trim(),
      ...(targetCase.status !== 'archived' ? { status } : {}),
    };
    await onSave(targetCase.id, payload);
  };

  return (
    <ModalDialog
      open={Boolean(targetCase)}
      onClose={onClose}
      title="Edit investigation case"
      subtitle={targetCase ? `Case ID: ${targetCase.id}` : undefined}
    >
      {targetCase && (
        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label htmlFor="edit-case-title" className="mb-1.5 block text-sm font-medium text-slate-200">
              Case title <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <input
              id="edit-case-title"
              type="text"
              className="forensic-input"
              value={title}
              onChange={(e) => {
                setTitle(e.target.value);
                if (errors.title) setErrors((prev) => ({ ...prev, title: undefined }));
              }}
              aria-invalid={Boolean(errors.title)}
              aria-describedby={errors.title ? 'edit-case-title-err' : undefined}
              required
            />
            {errors.title && (
              <p id="edit-case-title-err" className="mt-1 text-xs text-rose-300">
                {errors.title}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="edit-case-desc" className="mb-1.5 block text-sm font-medium text-slate-200">
              Description <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <textarea
              id="edit-case-desc"
              rows={3}
              className="forensic-input"
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                if (errors.description) setErrors((prev) => ({ ...prev, description: undefined }));
              }}
              aria-invalid={Boolean(errors.description)}
              aria-describedby={errors.description ? 'edit-case-desc-err' : undefined}
              required
            />
            {errors.description && (
              <p id="edit-case-desc-err" className="mt-1 text-xs text-rose-300">
                {errors.description}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="edit-case-scope" className="mb-1.5 block text-sm font-medium text-slate-200">
              Investigation scope <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <textarea
              id="edit-case-scope"
              rows={2}
              className="forensic-input"
              value={scope}
              onChange={(e) => {
                setScope(e.target.value);
                if (errors.investigation_scope)
                  setErrors((prev) => ({ ...prev, investigation_scope: undefined }));
              }}
              aria-invalid={Boolean(errors.investigation_scope)}
              aria-describedby={errors.investigation_scope ? 'edit-case-scope-err' : undefined}
              required
            />
            {errors.investigation_scope && (
              <p id="edit-case-scope-err" className="mt-1 text-xs text-rose-300">
                {errors.investigation_scope}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="edit-case-source" className="mb-1.5 block text-sm font-medium text-slate-200">
              Source information <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <input
              id="edit-case-source"
              type="text"
              className="forensic-input"
              value={source}
              onChange={(e) => {
                setSource(e.target.value);
                if (errors.source_information)
                  setErrors((prev) => ({ ...prev, source_information: undefined }));
              }}
              aria-invalid={Boolean(errors.source_information)}
              aria-describedby={errors.source_information ? 'edit-case-source-err' : undefined}
              required
            />
            {errors.source_information && (
              <p id="edit-case-source-err" className="mt-1 text-xs text-rose-300">
                {errors.source_information}
              </p>
            )}
          </div>

          {targetCase.status !== 'archived' && (
            <fieldset>
              <legend className="mb-2 text-sm font-medium text-slate-200">Case status</legend>
              <div className="flex flex-wrap gap-4">
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="edit-case-status"
                    value="active"
                    checked={status === 'active'}
                    onChange={() => setStatus('active')}
                    className="accent-blue-500"
                  />
                  Active
                </label>
                <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-slate-200">
                  <input
                    type="radio"
                    name="edit-case-status"
                    value="closed"
                    checked={status === 'closed'}
                    onChange={() => setStatus('closed')}
                    className="accent-amber-500"
                  />
                  Closed
                </label>
              </div>
            </fieldset>
          )}

          <div className="flex items-center justify-end gap-3 border-t border-navy-700 pt-4">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="rounded-lg border border-navy-600 bg-navy-800 px-4 py-2 text-sm font-medium text-slate-200 transition hover:bg-navy-700 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-60"
            >
              {submitting ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <Save className="h-4 w-4" aria-hidden="true" />
              )}
              Save changes
            </button>
          </div>
        </form>
      )}
    </ModalDialog>
  );
}
