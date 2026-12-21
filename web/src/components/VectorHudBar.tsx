import { useEffect, useRef, useState } from 'preact/hooks';
import { matchesIncidentFilter } from '@lib/soc-filters';
import { updateSocFilters } from '@lib/filterStore';
import { useSocFilters } from '@lib/use-soc-filters';
import {
  computeVectorSummaries,
  type VectorsDataPayload,
  type VectorSummary,
} from '@lib/vectors';
import '@styles/hud.css';

export interface VectorHudBarProps {
  readonly initialVectors: readonly VectorSummary[];
  readonly generatedAt: string;
}

/** Présente les indicateurs des vecteurs de menace et leur sélection. */
export default function VectorHudBar({ initialVectors, generatedAt }: VectorHudBarProps) {
  const filters = useSocFilters();
  const [payload, setPayload] = useState<VectorsDataPayload | null>(null);
  const activeId = filters.vecteur === 'all' ? null : filters.vecteur;
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const lastTriggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch('/map-data/vectors-data.json')
      .then((res) => (res.ok ? res.json() : null))
      .then((data: VectorsDataPayload | null) => {
        if (!cancelled && data) {
          setPayload(data);
        }
      })
      .catch(() => {
        // Conserve les métriques initiales pré-rendues en cas d'indisponibilité transitoire
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const vectors: readonly VectorSummary[] = payload
    ? computeVectorSummaries(
        payload.incidents.filter((item) =>
          matchesIncidentFilter(item, filters, generatedAt),
        ),
        payload.staticContext,
      )
    : initialVectors;

  const activeVector = activeId ? vectors.find((v) => v.id === activeId) ?? null : null;

  useEffect(() => {
    if (!activeId) return;
    lastTriggerRef.current ??= document.querySelector<HTMLButtonElement>('[data-vector-btn="' + activeId + '"]');
    closeBtnRef.current?.focus();

    /** Traite les raccourcis clavier de la fenêtre modale. */
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Tab') {
        const controls = closeBtnRef.current?.closest('section')?.querySelectorAll<HTMLElement>('button, a[href]');
        if (controls?.length) {
          const first = controls[0]!;
          const last = controls[controls.length - 1]!;
          if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
          else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
        }
      }
      if (event.key === 'Escape') {
        event.preventDefault();
        updateSocFilters({ vecteur: 'all' });
        lastTriggerRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeId]);

  /** Ferme la fenêtre modale active. */
  const closeModal = (): void => {
    updateSocFilters({ vecteur: 'all' });
    lastTriggerRef.current?.focus();
  };

  return (
    <div class="soc-metrics-slot">
      <div class="soc-vector-bar" role="region" aria-label="Compteurs opérationnels par vecteur">
        {vectors.map((vector) => (
          <button
            key={vector.id}
            type="button"
            class="soc-vector-card"
            data-vector-btn={vector.id}
            aria-haspopup="dialog"
            aria-expanded={activeId === vector.id ? 'true' : 'false'}
            onClick={(event) => {
              lastTriggerRef.current = event.currentTarget;
              updateSocFilters({ vecteur: vector.id });
            }}
          >
            <span class="soc-vector-meta">
              <span class="soc-vector-name">{vector.label}</span>
              <span class="soc-vector-sub">{vector.subtitle}</span>
            </span>
            <data class="soc-vector-count" data-vector-count={vector.id} value={vector.count}>
              {vector.count}
            </data>
          </button>
        ))}
      </div>

      {activeVector && (
        <div
          class="soc-hud-backdrop"
          onClick={(event) => {
            if (event.target === event.currentTarget) {
              closeModal();
            }
          }}
        >
          <section
            class="soc-hud-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="soc-hud-title"
          >
            <header class="soc-hud-header">
              <div>
                <p class="soc-hud-kicker">HUD VECTEUR · {activeVector.subtitle.toUpperCase()}</p>
                <h2 id="soc-hud-title" class="soc-hud-title">
                  {activeVector.label} ({activeVector.count})
                </h2>
              </div>
              <button
                ref={closeBtnRef}
                type="button"
                class="soc-hud-close"
                aria-label="Fermer le panneau contextuel HUD"
                onClick={closeModal}
              >
                Fermer ✕
              </button>
            </header>

            <div class="soc-hud-body">
              <p class="soc-hud-desc">{activeVector.description}</p>

              <ul class="soc-hud-list" aria-label={`Distribution statistique ${activeVector.label}`}>
                {activeVector.breakdown.map((item) => (
                  <li key={item.label} class="soc-hud-item">
                    <div class="soc-hud-item-row">
                      <span>{item.label}</span>
                      <span class="soc-hud-item-val">
                        {item.badge ? `[${item.badge}] ` : ''}
                        {item.count} ({item.percent} %)
                      </span>
                    </div>
                    <progress
                      class="soc-hud-progress"
                      max={100}
                      value={item.percent}
                      aria-label={`${item.label} : ${item.percent} %`}
                    />
                  </li>
                ))}
              </ul>

              <p class="soc-hud-ethics" role="note">
                {activeVector.attributionNote}
              </p>
            </div>

            <footer class="soc-hud-footer">
              <p class="soc-hud-gov">{activeVector.governanceNote}</p>
              {activeVector.filterSector ? (
                <button
                  type="button"
                  class="soc-btn"
                  onClick={() => {
                    updateSocFilters({ secteur: activeVector.filterSector });
                    closeModal();
                  }}
                >
                  {activeVector.actionLabel}
                </button>
              ) : activeVector.actionHref ? (
                <a class="soc-btn" href={activeVector.actionHref.startsWith('/evenements/')
                  ? '/evenements/' + window.location.search : activeVector.actionHref}>
                  {activeVector.actionLabel}
                </a>
              ) : null}
            </footer>
          </section>
        </div>
      )}
    </div>
  );
}
