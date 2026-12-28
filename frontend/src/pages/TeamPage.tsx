import { Code2, Database, GitBranch, Info, Layout, ShieldCheck } from 'lucide-react';
import { AppLayout } from '../layouts/AppLayout';
import { usePageTitle } from '../hooks/usePageTitle';

const DEV_TEAM_ROLES = [
  {
    slot: 'Person 1',
    area: 'Frontend & Navigation',
    icon: Layout,
    folder: 'frontend/src/',
    responsibilities: [
      'React + TypeScript application structure',
      'Dark cybersecurity design system & layout',
      'Sidebar navigation, breadcrumbs, and responsive views',
      'Shared reusable UI components',
    ],
  },
  {
    slot: 'Person 2',
    area: 'Backend & REST API',
    icon: Code2,
    folder: 'backend/app/api/ & services/',
    responsibilities: [
      'FastAPI application factory and router structure',
      'Service layer separation and error handling',
      'Case, evidence, dashboard, and activity endpoints',
      'OpenAPI / Swagger contract maintenance',
    ],
  },
  {
    slot: 'Person 3',
    area: 'Database & Data Models',
    icon: Database,
    folder: 'backend/app/database/ & models/',
    responsibilities: [
      'SQLite connection and foreign-key enforcement',
      'InvestigationCase, Evidence, and ActivityLog schemas',
      'Indexes, UTC timestamps, and migration planning',
      'Data model extensibility for future 16 modules',
    ],
  },
  {
    slot: 'Person 4',
    area: 'Repository & Integration',
    icon: GitBranch,
    folder: 'docs/ & repository root',
    responsibilities: [
      'Git branch organization and PR review workflow',
      'Integration testing across frontend, API, and vault',
      'Environment configuration and .gitignore hygiene',
      'Developer onboarding documentation',
    ],
  },
];

const PLANNED_RBAC_ROLES = [
  {
    role: 'Lead Investigator',
    status: 'Planned (Future Stage)',
    description: 'Creates/manages cases, reviews timelines, approves final grounded investigation reports.',
  },
  {
    role: 'Forensic Analyst',
    status: 'Planned (Future Stage)',
    description: 'Ingests evidence artifacts, runs hash verification, normalizes logs, inspects correlations.',
  },
  {
    role: 'Reviewer / Auditor',
    status: 'Planned (Future Stage)',
    description: 'Read-only access to activity logs, SHA-256 verification records, and claim-evidence citations.',
  },
  {
    role: 'System Administrator',
    status: 'Planned (Future Stage)',
    description: 'Manages user accounts, role assignments, retention policy, and vault storage settings.',
  },
];

export function TeamPage() {
  usePageTitle('Team / Users');

  return (
    <AppLayout
      title="Team & Collaboration Structure"
      description="Stage 0 role layout for the four-person development team and blueprint for future investigator access control."
      breadcrumbs={[{ label: 'Dashboard', to: '/' }, { label: 'Team / Users' }]}
    >
      {/* Clear Auth Status Notice */}
      <div className="mb-6 flex items-start gap-3 rounded-xl border border-amber-500/35 bg-amber-950/25 px-4 py-3.5 text-xs leading-relaxed text-amber-100">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
        <span>
          <strong>Authentication Not Implemented in Stage 0:</strong> This page represents the
          development-team ownership structure and planned RBAC roles only. No real user identities
          or login credentials are stored, and access control will be implemented in a future stage.
        </span>
      </div>

      {/* Four-person dev team */}
      <section className="mb-8" aria-labelledby="dev-team-heading">
        <h2 id="dev-team-heading" className="mb-4 text-base font-semibold text-slate-100">
          Stage 0 Four-Person Development Team
        </h2>
        <div className="grid gap-4 md:grid-cols-2">
          {DEV_TEAM_ROLES.map((member) => {
            const Icon = member.icon;
            return (
              <article
                key={member.slot}
                className="flex flex-col rounded-xl border border-navy-700 bg-navy-850 p-5"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-3">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-300">
                      <Icon className="h-5 w-5" aria-hidden="true" />
                    </div>
                    <div>
                      <p className="font-mono text-xs uppercase tracking-wider text-cyan-400">
                        {member.slot}
                      </p>
                      <h3 className="text-sm font-semibold text-slate-100">{member.area}</h3>
                    </div>
                  </div>
                  <span className="rounded border border-navy-600 bg-navy-900 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    {member.folder}
                  </span>
                </div>

                <ul className="mt-4 space-y-1.5 text-xs leading-relaxed text-slate-300">
                  {member.responsibilities.map((item) => (
                    <li key={item} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400/70" aria-hidden="true" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </article>
            );
          })}
        </div>
      </section>

      {/* Future RBAC Blueprint */}
      <section aria-labelledby="rbac-heading">
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-cyan-400" aria-hidden="true" />
          <h2 id="rbac-heading" className="text-base font-semibold text-slate-100">
            Planned Role-Based Access Control (RBAC) Structure
          </h2>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {PLANNED_RBAC_ROLES.map((item) => (
            <article key={item.role} className="rounded-xl border border-navy-700 bg-navy-850/70 p-4">
              <span className="inline-flex rounded-full border border-navy-600 bg-navy-900 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                {item.status}
              </span>
              <h3 className="mt-3 text-sm font-semibold text-slate-100">{item.role}</h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{item.description}</p>
            </article>
          ))}
        </div>
      </section>
    </AppLayout>
  );
}
