import { realpathSync, statSync } from 'node:fs';
import path from 'node:path';

/**
 * Résout une route dans la racine canonique du site, y compris les index et les pages sans extension.
 * Les liens qui pointent hors de cette racine et les fichiers spéciaux sont exclus.
 *
 * @param {string} root Chemin absolu du site obtenu avec realpathSync.
 * @param {string} pathname Chemin encodé de la requête.
 * @returns {string | null} Fichier ordinaire à servir ou null si la route est indisponible.
 */
export function resolveFilePath(root, pathname) {
  try {
    const decoded = decodeURIComponent(pathname);
    if (!decoded.startsWith('/') || decoded.includes('\\') || decoded.split('/').includes('..')) {
      return null;
    }
    let file = path.join(root, decoded);
    const info = statSync(file, { throwIfNoEntry: false });
    if (info?.isDirectory()) file = path.join(file, 'index.html');
    else if (!info) file += '.html';

    const canonical = realpathSync(file);
    if (!canonical.startsWith(root + path.sep)) return null;
    return statSync(canonical).isFile() ? canonical : null;
  } catch {
    return null;
  }
}
