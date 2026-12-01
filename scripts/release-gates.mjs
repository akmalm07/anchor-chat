import { strict as assert } from "node:assert";

assert.equal(process.env.GITHUB_REF, "refs/heads/main", "Release must use main.");
assert.equal(process.env.ANCHOR_REF_PROTECTED, "true", "Protect main before releasing.");
const { GITHUB_API_URL, GITHUB_REPOSITORY, GITHUB_TOKEN } = process.env;
assert(GITHUB_API_URL && GITHUB_REPOSITORY && GITHUB_TOKEN, "GitHub release context is required.");

for (const name of ["anchor-relay-release", "anchor-frontend-release"]) {
  const response = await fetch(`${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/environments/${name}`, {
    headers: { Authorization: `Bearer ${GITHUB_TOKEN}`, Accept: "application/vnd.github+json" },
    redirect: "error", signal: AbortSignal.timeout(10_000),
  });
  assert(response.ok, `Could not verify protection for ${name}.`);
  const settings = await response.json();
  const reviewers = settings.protection_rules?.find(rule => rule.type === "required_reviewers");
  assert(reviewers?.prevent_self_review && reviewers.reviewers?.length > 0,
    `${name} needs at least one required reviewer and prevention of self-review.`);
  assert(settings.deployment_branch_policy?.protected_branches,
    `${name} needs the protected-branches-only release policy.`);
}
