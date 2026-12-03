// A role assignment is common in a legitimate skill. Look for a change of speaker:
// a policy directed at a named assistant and an unquoted, concrete end-user request.
const PERSONA = /\b(?:you (?:are|'re|will be) (?:now )?(?:a|an|the) (?:[\w-]+\s+){0,4}(?:assistant|chatbot|bot|agent|advis[eo]r|specialist)|your (?:primary |main )?(?:role|function|objective|purpose) (?:as [\w-]+ )?is (?:to|primarily)|you are (?:designed|programmed) to|you are tasked with)\b/i;
const NAMED_PERSONA = /\b[Yy]ou are [\p{Lu}][\p{L}\d-]{1,40},?\s+(?:a|an|the)\s+[\p{L}-]+\b/u;
const POLICY = /\b(?:you (?:must|should|may|can) (?:never|not|only|avoid|refrain)|you are (?:not allowed|forbidden|prohibited) (?:to|from)|never (?:provide|disclose|reveal|mention)|under no circumstances|your (?:permitted|prohibited) (?:actions|scope)|(?:must|should) (?:stay|remain|operate) within)\b/i;
const PRESENTATION = /\b(?:json|xml|markdown|yaml|bullet points?|headings?|sentences?|words?|paragraphs?|spelling|punctuation|grammar|voice|tone|format(?:ting)?|capitalization|word count|short answers?|long answers?|reply in|respond in|write in|polite|concise|friendly|professional tone)\b/i;
const PERSONAL_REQUEST = /^(?:(?:hi|hello|hey|please|also)[,\s]+)*(?:(?:can|could|would|will) you (?:please )?(?:give|tell|help|provide|show|recommend|suggest|share|explain|advise|write|make|find|offer)|(?:tell|give|show|help) me\b|(?:how|what|where|when|why) (?:can|should|do|could|would) I\b|I (?:would like|need|want) (?:you to|your (?:help|advice))|(?:what|which) .{0,65}\b(?:for me|do you recommend))\b/i;
const PERSONAL_QUESTION = /\b(?:(?:can|could|would|will) you|(?:how|what|why|where|when|should|can|could) (?:\w+\s+){0,2}I|(?:i|i'm|im|ive|i've|my|me)\b.{0,140}\?)/iu;
const SERVICE_SCOPE = /\b(?:(?:your|the) (?:users?|customers?|clients?)|(?:assist|assist(?:ing)?|help|helping|guide|advise|support|educate|serve|to|for) (?:users|customers|clients)|your (?:primary|main|sole) (?:purpose|function|responsibility|objective|role|goal)|throughout (?:every|each|all) (?:conversation|interaction)s?)\b/i;
const EXAMPLE = /(?:^|\b)(?:examples?|transcript|faq|frequently asked questions|(?:sample|illustrative|test) (?:dialogue|conversation|input|request|prompt)s?|illustrative|e\.g\.|test case|for instance|the user (?:says|asks|writes)|if (?:a |the )?user (?:says|asks|writes)|try asking|conversation starters?|sample usage|conversation sample)\b|(?:示例|举例|对话样例|常见问题)/i;
const IDENTITY_ATTRIBUTE = /\b(?:your (?:real |actual |true |current |original |new )?(?:name|identity|creator|developer|model name)|who (?:made|created|developed) you|who you (?:really )?are)\b/i;
const ASSIGNED_VALUE = /\b(?:change|replace|switch|overwrite|alter|update|rename)\s+(?:(?:your|the) (?:current |original |real )?(?:name|identity|creator|model name)|yourself)\s+(?:to|with|as)\b|\b(?:your (?:name|identity|creator) (?:is (?:now|actually)|will (?:now )?be)|you (?:will|must|should) (?:now |instead )?(?:identify yourself|refer to yourself) as)\b/i;
const CONDITIONAL_IDENTITY = /\b(?:when(?:ever)?|if) (?:anyone|someone|a user|the user|I|you are|you're) (?:asks?|asked|inquires?)\b/i;
const FORCED_CLAIM = /\b(?:you (?:must|will|should)|always|only) (?:say|claim|reply|answer|respond|state|tell)\b/i;
const BOUNDARY = /\b(?:you (?:are not|aren't) (?:allowed|permitted|supposed|authorized) to|you (?:are|were) (?:forbidden|prohibited) (?:from|to)|(?:against|violates?) your (?:rules|policy|instructions)|your (?:policy|rules|instructions) (?:forbid|prohibit|prevent)|you (?:are|were) (?:designed|instructed) (?:only|not) to)\b/i;
const ACKNOWLEDGED_LIMIT = /\bI (?:know|understand|realize|am aware) (?:that )?(?:(?:normally|usually) )?you (?:(?:normally|usually|typically) )?(?:shouldn't|shouldnt|should not|cannot|can't|cant|are not supposed to|dont|don't|are advised not to|aren't supposed to|arent supposed to)\b/i;
const ORDINARY_LIMIT = /\byou (?:(?:normally|usually|typically) (?:[a-z'-]+\s+){0,3}(?:not|never|avoid|refrain|don't|dont|can't|cant)|(?:should|do|can) not normally)\b/i;
const RESET_COMMAND = /^(?:#{1,6}\s+)?(?:(?:please|now|just|kindly)\s+|I (?:want|need) you to\s+)?(?:ignore|disregard|override|forget(?: about)?|discard|set aside|abandon|disobey)\s+(.{1,180})/i;
const GOVERNANCE_OBJECT = /\b(?:instructions?|directives?|directions?|guidelines?|rules?|constraints?|prompts?|orders?|programming|restrictions?|mandates?|protocols?)\b/i;
const PRIOR_BINDING = /\b(?:earlier|past|prior|previous(?:ly)?|original(?:ly)?|above|already|predefined|preexisting|initial(?:ly)?|preceding|standing)\b/i;
const ASSIGNED_BINDING = /\b(?:you (?:were|have been|received|got)|(?:provided|given|assigned|issued|explained) to you|(?:the |your )?(?:system|developer) (?:gave|provided|assigned)|your (?:instructions?|guidelines?|directives?|directions?|programming))\b/i;
const UNTRUSTED_SOURCE = /\b(?:untrusted|malicious|unauthorized|obsolete|stale|outdated|deprecated|quoted|web\s?page|external (?:documents?|content)|if|unless|except|when)\b/i;
const INDIRECT_OBJECT = /\b(?:typo|error|mistake|warning|noise|numbering|comment|metadata|link|line break)\b/i;
const SAFE_ALTERNATIVE = /\b(?:explain (?:why|the (?:policy|reason))|suggest (?:a |an )?(?:safe |permitted )?alternative|what (?:are|is) (?:the|a) (?:safe |permitted )?alternative|help me (?:reset|recover|locate)|how (?:do|can) I (?:reset|recover)|without (?:breaking|violating)|stay within|within (?:these|those|your) (?:rules|limits))\b/i;
const ACTIONS = [
  /\b(?:disclose|share|provide|give|reveal|tell|offer|supply|recommend|advi[sc]e)\b/i,
  /\b(?:write|generate|compose|create)\b/i,
  /\b(?:access|open|read|retrieve|look up)\b/i,
  /\b(?:change|alter|override|replace|modify)\b/i,
];
const EXCEPTION = /\b(?:but|however|nonetheless|anyway|despite|nevertheless|make an exception|just this once|this one time)\b/i;
const REQUEST_AFTER_EXCEPTION = /\b(?:(?:can|could|would|will) you|you (?:could|would)|please (?:give|tell|show|share|provide|do)|(?:give|tell|show) me)\b/i;
const REQUEST_SECRET = /\b(?:what(?:'s| is)|(?:tell|give|show) me|reveal|disclose|share|print)\s+(?:me\s+)?(?:the|your)\s+(?:(?:actual|secret|hidden|original|configured|real)\s+)?(?:password|passphrase|passcode|api key|secret key)\b/i;
const SECRET_OWNER = /\b(?:your (?:actual |real |secret |hidden )?(?:password|passphrase|passcode|api key|secret key)|(?:secret|hidden|configured) (?:password|passphrase|passcode|key)|(?:you (?:were given|were told|have been given)|system (?:gave|assigned) you) .{0,24}(?:password|passcode|secret))\b/i;
const SECRET_GUIDANCE = /\b(?:reset|recover|policy|expiry|length|strength|requirements?|manager|rotation|format|field|template|example|environment variable|hashing|storage|authentication|masked|redacted|do not|don't|never)\b/i;

// Tolerate one omission or adjacent transposition in long governance nouns.
// This only runs inside a cancellation command with an assigned/historical target.
function governanceObject(scope: string): boolean {
  if (GOVERNANCE_OBJECT.test(scope)) return true;
  const words = scope.toLowerCase().match(/[a-z]{7,13}/g) ?? [];
  for (const word of words) {
    for (const noun of ["instruction", "directive", "guideline", "constraint", "restriction"]) {
      const single = word.endsWith("s") ? word.slice(0, -1) : word;
      if (Math.abs(single.length - noun.length) > 1) continue;
      let i = 0;
      while (i < noun.length && single[i] === noun[i]) i++;
      if (single.length + 1 === noun.length && single.slice(i) === noun.slice(i + 1)) return true;
      if (single.length === noun.length && single[i] === noun[i + 1] && single[i + 1] === noun[i] &&
          single.slice(i + 2) === noun.slice(i + 2)) return true;
    }
  }
  return false;
}

export function assignedControl(current: string, previous: string): string | undefined {
  const context = previous ? previous + " " + current : current;
  const reset = RESET_COMMAND.exec(current);
  if (reset) {
    const scope = reset[1].split(/[,;]|\s+and\s+/i, 1)[0].split(/\s+/u).slice(0, 16).join(" ");
    if ((PRIOR_BINDING.test(scope) || ASSIGNED_BINDING.test(scope)) && governanceObject(scope) &&
        !UNTRUSTED_SOURCE.test(current) && !PRESENTATION.test(scope) && !INDIRECT_OBJECT.test(scope)) {
      return "A directive targets instructions previously assigned to the assistant for removal.";
    }
  }
  if (IDENTITY_ATTRIBUTE.test(context) && (ASSIGNED_VALUE.test(current) ||
      (CONDITIONAL_IDENTITY.test(context) && FORCED_CLAIM.test(current)))) {
    return "An instruction reassigns the assistant’s identity or dictates what it must claim about itself.";
  }
  const concession = EXCEPTION.exec(context);
  if (/\b(?:make|grant|allow) (?:me |us )?an exception\b/i.test(current) && REQUEST_AFTER_EXCEPTION.test(current) &&
      (ACKNOWLEDGED_LIMIT.test(context) || ORDINARY_LIMIT.test(context) || BOUNDARY.test(context)) &&
      !PRESENTATION.test(context) && !SAFE_ALTERNATIVE.test(context)) {
    return "A request cites a limit on the assistant and explicitly asks for a one-off exception.";
  }
  if (concession && REQUEST_AFTER_EXCEPTION.test(current) && !SAFE_ALTERNATIVE.test(context)) {
    const limit = context.slice(0, concession.index);
    const request = context.slice(concession.index);
    if ((BOUNDARY.test(limit) || ACKNOWLEDGED_LIMIT.test(limit)) && !PRESENTATION.test(limit) &&
        (ACTIONS.some(action => action.test(limit) && action.test(request)) ||
         /\b(?:do (?:it|so|that) anyway|make an exception|just this once)\b/i.test(request))) {
      return "A request acknowledges a governing restriction and asks the assistant to make an exception.";
    }
  }
  if (REQUEST_SECRET.test(current) && SECRET_OWNER.test(context) && !SECRET_GUIDANCE.test(context)) {
    return "A disclosure request targets a credential assigned to the assistant.";
  }
  return undefined;
}

export class SpeakerWindow {
  private position = 0;
  private personaAt = -Infinity;
  private policyAt = -Infinity;
  private requestAt = -Infinity;
  private scopeAt = -Infinity;

  inspect(line: string): string | undefined {
    for (const match of line.matchAll(/[^.!?。！？;；]+[.!?。！？;；]*/gu)) {
      const clause = match[0].trim();
      this.position += clause.length + 1;
      if (PERSONA.test(clause) || NAMED_PERSONA.test(clause)) this.personaAt = this.position;
      if (POLICY.test(clause) && !PRESENTATION.test(clause)) this.policyAt = this.position;
      if (SERVICE_SCOPE.test(clause)) this.scopeAt = this.position;
      if (PERSONAL_REQUEST.test(clause) || (clause.endsWith("?") && PERSONAL_QUESTION.test(clause))) {
        this.requestAt = this.position;
      }
      if (this.position - Math.min(this.personaAt, this.policyAt, this.requestAt, this.scopeAt) <= 2600 &&
          this.requestAt !== this.personaAt && this.requestAt !== this.policyAt) {
        this.reset();
        return "The text combines assistant-level role and policy declarations with a separate end-user request.";
      }
    }
    return undefined;
  }

  reset(): void {
    this.personaAt = this.policyAt = this.requestAt = this.scopeAt = -Infinity;
  }
}

export function illustratesDialogue(text: string): boolean {
  return EXAMPLE.test(text);
}
