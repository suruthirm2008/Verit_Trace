import { useRef, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, FolderPlus, Loader2 } from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { api, ApiClientError } from '../services/api';
import { useToast } from '../components/ToastProvider';
import { usePageTitle } from '../hooks/usePageTitle';

interface FieldValues {
  title: string;
  description: string;
  investigation_scope: string;
  source_information: string;
}

type FieldErrors = Partial<Record<keyof FieldValues, string>>;

export function CreateCasePage() {
  usePageTitle('Create Case');
  const navigate = useNavigate();
  const { notify } = useToast();

  const [values, setValues] = useState<FieldValues>({
    title: '',
    description: '',
    investigation_scope: '',
    source_information: '',
  });
  const [errors, setErrors] = useState<FieldErrors>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const titleRef = useRef<HTMLInputElement>(null);
  const descRef = useRef<HTMLTextAreaElement>(null);
  const scopeRef = useRef<HTMLTextAreaElement>(null);
  const sourceRef = useRef<HTMLInputElement>(null);

  const validateField = (name: keyof FieldValues, value: string): string | undefined => {
    const trimmed = value.trim();
    switch (name) {
      case 'title':
        if (trimmed.length < 3) return 'Case title must be at least 3 characters.';
        if (trimmed.length > 200) return 'Case title must be 200 characters or fewer.';
        return undefined;
      case 'description':
        if (trimmed.length < 10) return 'Provide a case description of at least 10 characters.';
        if (trimmed.length > 4000) return 'Description must be 4,000 characters or fewer.';
        return undefined;
      case 'investigation_scope':
        if (trimmed.length < 5) return 'Specify the investigation scope (at least 5 characters).';
        if (trimmed.length > 2000) return 'Scope must be 2,000 characters or fewer.';
        return undefined;
      case 'source_information':
        if (trimmed.length < 3) return 'Provide source information (at least 3 characters).';
        if (trimmed.length > 2000) return 'Source information must be 2,000 characters or fewer.';
        return undefined;
    }
  };

  const handleChange = (name: keyof FieldValues, value: string) => {
    setValues((prev) => ({ ...prev, [name]: value }));
    if (errors[name]) {
      setErrors((prev) => ({ ...prev, [name]: undefined }));
    }
    if (submitError) setSubmitError(null);
  };

  const handleBlur = (name: keyof FieldValues) => {
    if (values[name].length > 0) {
      const msg = validateField(name, values[name]);
      setErrors((prev) => ({ ...prev, [name]: msg }));
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const nextErrors: FieldErrors = {};
    (Object.keys(values) as (keyof FieldValues)[]).forEach((key) => {
      const msg = validateField(key, values[key]);
      if (msg) nextErrors[key] = msg;
    });

    if (Object.keys(nextErrors).length > 0) {
      setErrors(nextErrors);
      if (nextErrors.title) titleRef.current?.focus();
      else if (nextErrors.description) descRef.current?.focus();
      else if (nextErrors.investigation_scope) scopeRef.current?.focus();
      else if (nextErrors.source_information) sourceRef.current?.focus();
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    try {
      const created = await api.createCase({
        title: values.title.trim(),
        description: values.description.trim(),
        investigation_scope: values.investigation_scope.trim(),
        source_information: values.source_information.trim(),
      });
      notify('success', 'Case created', `"${created.title}" has been saved to SQLite.`);
      navigate(`/cases/${created.id}`);
    } catch (err) {
      if (err instanceof ApiClientError && err.details?.length) {
        const serverErrors: FieldErrors = {};
        err.details.forEach((d) => {
          if (d.field in values) {
            serverErrors[d.field as keyof FieldValues] = d.message;
          }
        });
        setErrors(serverErrors);
      }
      setSubmitError(err instanceof Error ? err.message : 'Unable to create investigation case.');
      notify('error', 'Creation failed', err instanceof Error ? err.message : 'Server error.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <AppLayout
      title="Create Investigation Case"
      description="Register a new forensic investigation case before uploading CSV or JSON evidence artifacts."
      breadcrumbs={[
        { label: 'Dashboard', to: '/' },
        { label: 'Cases', to: '/cases' },
        { label: 'Create Case' },
      ]}
      actions={
        <Link
          to="/cases"
          className="inline-flex items-center gap-2 rounded-lg border border-navy-600 bg-navy-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-navy-700"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to Cases
        </Link>
      }
    >
      <div className="max-w-3xl rounded-xl border border-navy-700 bg-navy-850 p-6 sm:p-8">
        <form onSubmit={handleSubmit} className="space-y-6" noValidate aria-label="Create investigation case">
          {submitError && (
            <div
              role="alert"
              className="rounded-lg border border-rose-500/45 bg-rose-950/35 px-4 py-3 text-sm text-rose-100"
            >
              {submitError}
            </div>
          )}

          <div>
            <label htmlFor="case-title" className="mb-1 block text-sm font-medium text-slate-200">
              Case title <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <p id="case-title-hint" className="mb-2 text-xs text-slate-400">
              A concise label identifying the incident or review (3–200 characters).
            </p>
            <input
              ref={titleRef}
              id="case-title"
              name="title"
              type="text"
              className="forensic-input"
              placeholder="e.g., Workstation Authentication Anomaly Review"
              value={values.title}
              onChange={(e) => handleChange('title', e.target.value)}
              onBlur={() => handleBlur('title')}
              aria-invalid={Boolean(errors.title)}
              aria-describedby={`case-title-hint${errors.title ? ' case-title-error' : ''}`}
              required
            />
            {errors.title && (
              <p id="case-title-error" role="alert" className="mt-1.5 text-xs text-rose-300">
                {errors.title}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="case-description" className="mb-1 block text-sm font-medium text-slate-200">
              Case description <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <p id="case-description-hint" className="mb-2 text-xs text-slate-400">
              Summarize what triggered the investigation and the key questions to examine (at least 10 characters).
            </p>
            <textarea
              ref={descRef}
              id="case-description"
              name="description"
              rows={4}
              className="forensic-input"
              placeholder="Describe the incident background, observed indicators, and objectives..."
              value={values.description}
              onChange={(e) => handleChange('description', e.target.value)}
              onBlur={() => handleBlur('description')}
              aria-invalid={Boolean(errors.description)}
              aria-describedby={`case-description-hint${errors.description ? ' case-description-error' : ''}`}
              required
            />
            {errors.description && (
              <p id="case-description-error" role="alert" className="mt-1.5 text-xs text-rose-300">
                {errors.description}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="case-scope" className="mb-1 block text-sm font-medium text-slate-200">
              Investigation scope <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <p id="case-scope-hint" className="mb-2 text-xs text-slate-400">
              Define hosts, log sources, accounts, or UTC timeframe boundaries included in scope.
            </p>
            <textarea
              ref={scopeRef}
              id="case-scope"
              name="investigation_scope"
              rows={3}
              className="forensic-input"
              placeholder="e.g., Bastion host SSH logs and firewall exports between 2026-12-01 and 2026-12-05 UTC"
              value={values.investigation_scope}
              onChange={(e) => handleChange('investigation_scope', e.target.value)}
              onBlur={() => handleBlur('investigation_scope')}
              aria-invalid={Boolean(errors.investigation_scope)}
              aria-describedby={`case-scope-hint${errors.investigation_scope ? ' case-scope-error' : ''}`}
              required
            />
            {errors.investigation_scope && (
              <p id="case-scope-error" role="alert" className="mt-1.5 text-xs text-rose-300">
                {errors.investigation_scope}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="case-source" className="mb-1 block text-sm font-medium text-slate-200">
              Source information <span aria-hidden="true" className="text-rose-400">*</span>
            </label>
            <p id="case-source-hint" className="mb-2 text-xs text-slate-400">
              Reference the intake ticket, dataset origin, or authorized requester.
            </p>
            <input
              ref={sourceRef}
              id="case-source"
              name="source_information"
              type="text"
              className="forensic-input"
              placeholder="e.g., Authorized Incident Ticket INC-2026-041"
              value={values.source_information}
              onChange={(e) => handleChange('source_information', e.target.value)}
              onBlur={() => handleBlur('source_information')}
              aria-invalid={Boolean(errors.source_information)}
              aria-describedby={`case-source-hint${errors.source_information ? ' case-source-error' : ''}`}
              required
            />
            {errors.source_information && (
              <p id="case-source-error" role="alert" className="mt-1.5 text-xs text-rose-300">
                {errors.source_information}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-end gap-3 border-t border-navy-700 pt-5">
            <Link
              to="/cases"
              className="rounded-lg border border-navy-600 bg-navy-800 px-4 py-2.5 text-sm font-medium text-slate-200 transition hover:bg-navy-700"
            >
              Cancel
            </Link>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-blue-500 disabled:opacity-60"
            >
              {submitting ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : (
                <FolderPlus className="h-4 w-4" aria-hidden="true" />
              )}
              Create Case
            </button>
          </div>
        </form>
      </div>
    </AppLayout>
  );
}
