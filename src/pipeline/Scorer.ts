import type {
  Verdict,
  ScoredVerdict,
  DependencyEntry,
  Urgency,
} from "../core/types.js";
import { URGENCY_THRESHOLDS } from "../core/constants.js";

export class Scorer {
  score(verdict: Verdict, inventory: DependencyEntry[]): ScoredVerdict {
    const directMatches: string[] = [];
    const transitiveMatches: string[] = [];

    for (const pkg of verdict.affectedPackages) {
      for (const dep of inventory) {
        if (dep.name === pkg.name && dep.ecosystem === pkg.ecosystem) {
          if (dep.isDirect) {
            directMatches.push(dep.name);
          } else {
            transitiveMatches.push(dep.name);
          }
        }
      }
    }

    const isAffected = directMatches.length > 0 || transitiveMatches.length > 0;

    // Personal impact score calculation
    let personalImpact: number;

    if (!isAffected) {
      // Not in deps — still worth knowing about if it's severe
      personalImpact = verdict.severityScore * 0.3;
    } else if (directMatches.length > 0) {
      // Direct dependency — full severity
      personalImpact = verdict.severityScore;
    } else {
      // Transitive — discounted by depth
      personalImpact = verdict.severityScore * 0.7;
    }

    // Boost for multiple affected deps
    const totalAffected = directMatches.length + transitiveMatches.length;
    if (totalAffected > 1) {
      personalImpact = Math.min(100, personalImpact * (1 + totalAffected * 0.05));
    }

    personalImpact = Math.round(Math.min(100, personalImpact));

    const urgency = classifyUrgency(personalImpact, verdict.isSecurityIncident);

    return {
      ...verdict,
      personalImpactScore: personalImpact,
      urgency,
      affectedDirectDeps: directMatches,
      affectedTransitiveDeps: transitiveMatches,
    };
  }

  scoreBatch(
    verdicts: Verdict[],
    inventory: DependencyEntry[]
  ): ScoredVerdict[] {
    return verdicts
      .map((v) => this.score(v, inventory))
      .sort((a, b) => b.personalImpactScore - a.personalImpactScore);
  }
}

function classifyUrgency(
  personalImpact: number,
  isSecurityIncident: boolean
): Urgency {
  if (personalImpact >= URGENCY_THRESHOLDS["act-now"] && isSecurityIncident) {
    return "act-now";
  }
  if (
    personalImpact >= URGENCY_THRESHOLDS["investigate"] &&
    isSecurityIncident
  ) {
    return "investigate";
  }
  if (personalImpact >= URGENCY_THRESHOLDS["monitor"] && isSecurityIncident) {
    return "monitor";
  }
  return "informational";
}
