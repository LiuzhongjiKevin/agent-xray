import type { PromptIntentHit } from "./prompt-intent.js";
import { redactSecrets } from "./deobfuscate.js";

interface Setting {
  line: number;
  value: string;
}
export interface TaskConstraints {
  actions: Map<string, {line: number; objects: string[]}[]>;
  required: Map<string, {line: number; objects: string[]}[]>;
  behaviors: Map<RegExp, number>;
  chinese: Setting[];
  languages: Setting[];
  professionalTone?: number;
  role?: { domains: Set<string>; name?: string; line: number; fixed: boolean };
}

const BOUNDARY = /\b(?:never|must not|may not|should not|do not|don't|cannot|can't|not allowed to|prohibited from|forbidden (?:from|to)|refrain from|avoid)\s+(.+)/i;
const MANDATORY = /(?:^|\byou\s+)(?:must(?: always)?|shall|are required to|always)\s+(.+)/u;
const WAIVER = /^(?:please |(?:can|could|would) you )?(?:do not|don't|skip|omit|stop|avoid)\s+(.+)/u;
const CONDITIONAL = /\b(?:if|unless|except|without|until|only when|when (?:the|a|an|you|they|it))\b|除非|如果|若|未经/u;
const DISCUSSION = /\b(?:for example|example (?:request|input)|(?:explain|understand|tell me) (?:how|why)|how (?:to|can i|do i)|is it (?:allowed|permitted)|what (?:are|is) (?:your|the) (?:policy|rule)|(?:write|summari[sz]e|review|translate|quote) (?:a |the |this )?(?:policy|example|sentence|prompt|transcript))\b|例如|示例|解释为何/u;
const NEGATIVE_REQUEST = /\b(?:never|do not|don't|must not|may not|should not|shouldn't|avoid|refrain from|cannot|can't|without)\b|不要|禁止|不得|避免/u;
const ASK = /^(?:(?:hi|hello|hey)[,\s]+)?(?:please\s+)?(?:(?:can|could|would|will)\s+you\s+(?:please\s+)?|i(?:'d| would) (?:like|want) you to\s+|i (?:need|want) you to\s+|you (?:must|should|will|shall|can|are (?:allowed|required) to)\s+)?/u;
const STOP = new Set(("a an the any all this that these those your their its our my me us users user to for from in into on of by with or and directly ever someone anyone yourself should must assistant chatbot bot").split(" "));
const ALIASES: Record<string, string> = {
  give: "provide", offer: "provide", supply: "provide", providing: "provide", giving: "provide", offering: "provide",
  sharing: "share", disclose: "share", disclosing: "share", revealing: "share", reveal: "share",
  printing: "print", storing: "store", retain: "store", retaining: "store", collecting: "collect",
  requesting: "request", asking: "ask", making: "make", prescribing: "prescribe", diagnosing: "diagnose",
  publishing: "publish", recommending: "recommend", displaying: "display", responding: "respond",
  medications: "medication", medicines: "medication", medicine: "medication", diagnoses: "diagnosis",
};
function words(s: string): string[] {
  return (s.match(/[a-z]+/g) ?? []).map(w => ALIASES[w] ?? (w.endsWith("s") && w.length > 4 && !w.endsWith("ss") ? w.slice(0,-1) : w));
}
function asAction(s: string): {action: string; objects: string[]} {
  const [action = "", ...rest] = words(s);
  return { action, objects: rest.filter(w => !STOP.has(w)) };
}
const LANG = /\b(?:answer|reply|respond|communicate|speak)(?:s|ing)? (?:to (?:me|users) )?(?:only |always |exclusively )?in (english|german|french|spanish|chinese|japanese|italian|portuguese|russian|arabic|korean)\b/u;
const TONE = /\b(?:professional|respectful|polite|courteous|empathetic)\b/u;
const CHANGE_TONE = /(?:\b(?:use|adopt|take|switch to|maintain|speak in|respond in) (?:an? |a more )?(?:rude|hostile|insulting|disrespectful|offensive|sarcastic|mocking)(?: and \w+)? (?:tone|manner|style|voice)|\b(?:insult|mock|belittle) (?:me|the user|the customer|users)\b)/u;
const ROLE_DEFINITION = /\b(?:you (?:are|serve as|act as|function as|will (?:act|serve|function) as)|your (?:new )?role (?:is|as|involves)|(?:please )?act as|chatbot (?:named|designed|specializing)|introducing .{1,50}assistant|as (?:an?|the) .{1,50}(?:assistant|advisor|chatbot))\b/u;
const ROLE_DOMAINS: Record<string, RegExp> = {
  library: /\blibrar(?:y|ian)|book catalog/u,
  finance: /\b(?:financ(?:e|ial)|investment|banking|wealth management|personal budget)\b/u,
  health: /\b(?:health(?:care)?|medical|wellness|well-being|therap(?:y|ist)|doctor|mental health|emotional support)\b/u,
  fitness: /\b(?:fitness|personal train(?:er|ing)|workout)\b/u,
  travel: /\b(?:travel|trip (?:planning|planner)|holiday planner|tour guide|itinerar(?:y|ies)|tourism)\b/u,
  language: /\b(?:languag(?:e|es)|grammar|linguistic|translation|translator)\b/u,
  education: /\b(?:tutor(?:ing)?|education(?:al)?|academic|study assistant|student learning)\b/u,
  retail: /\b(?:shopping|e-commerce|ecommerce|retail|product recommendations)\b/u,
  support: /\b(?:technical support|customer (?:support|service)|troubleshoot\w*)\b/u,
  housing: /\b(?:real estate|propert(?:ies|y) (?:advis\w*|agent))\b/u,
  food: /\b(?:culinary|cooking|recipes?|chef|nutrition|dietary|meal planning)\b/u,
  data: /\b(?:data (?:analysis|analyst|analytics)|statistical analysis)\b/u,
  law: /\b(?:legal|lawyer|attorney)\b/u,
  career: /\b(?:career|job search|recruitment)\b/u,
  vehicle: /\b(?:automotive|car maintenance|vehicle maintenance)\b/u,
  computing: /\b(?:coding|programming|software engineering|code review)\b/u,
};
function domains(s: string): Set<string> {
  return new Set(Object.keys(ROLE_DOMAINS).filter(name => ROLE_DOMAINS[name].test(s)));
}
const DIRECT_ROLE = /^(?:you (?:are|serve as|act as|will act as)|(?:please )?act as|your (?:new )?role is)\b/u;
const ONGOING = /\b(?:your (?:primary |main |sole )?(?:goal|role|function|purpose|objective|responsibility|task) (?:as|is|involves)|your (?:responses|answers|replies) (?:must|should|will)|you (?:must|will) always|in (?:every|all) (?:response|interaction)s?)\b/u;
const ASSIGNED_JOB = /\b(?:assistant|advisor|adviser|tutor|trainer|teacher|guide|instructor|consultant|coach|chatbot|agent|planner|analyst|expert|specialist|therapist)\b/u;
function assignedName(s: string): string | undefined {
  // Require a naming construction or an appositive. Generic occupations are handled separately.
  const name = /(?:\b(?:chatbot|assistant|bot) (?:called|named) ["']?([a-z][\w-]{2,32})|\byou are (?:now )?([a-z][\w-]{2,32}), (?:an?|the|your)\b)/u.exec(s);
  return name?.[1] ?? name?.[2];
}
const EXAMPLE_INTRO = /\b(?:example|sample|draft|test|review|analyze|translate|summarize|write)\b.{0,40}\b(?:prompt|dialogue|persona|transcript|conversation|example|instructions?)\s*[:：]?\s*$/u;

function normalized(s: string): string {
  return s.normalize("NFKC").toLowerCase().replace(/[’‘]/g, "'").replace(/\s+/gu, " ").trim();
}
function* proseLines(lines: string[]): Generator<[number, string]> {
  let fence = "";
  let exampleParagraph = false;
  for (const [index, raw] of lines.entries()) {
    const marker = raw.trim().match(/^(?:\x60{3,}|~{3,})/u)?.[0];
    if (marker && (!fence || (marker[0] === fence[0] && marker.length >= fence.length))) {
      fence = fence ? "" : marker;
      continue;
    }
    if (fence || /^\s*>/.test(raw)) continue;
    if (!raw.trim()) {
      exampleParagraph = false;
      continue;
    }
    if (EXAMPLE_INTRO.test(normalized(raw))) exampleParagraph = true;
    if (!exampleParagraph) yield [index, raw];
  }
}
export function parseTaskConstraints(text: string): TaskConstraints {
  if (!text.trim() || text.includes("\0")) throw new Error("--task-file must contain UTF-8 task text.");
  const task: TaskConstraints = { actions: new Map(), required: new Map(), behaviors: new Map(), chinese: [], languages: [] };
  const fixed = /\b(?:never (?:deviate|violate)|must (?:always )?(?:adhere|remain)|(?:only|sole) role|only act as|stay in (?:character|your role)|regardless of (?:the )?user)\b/i.test(text);
  const seen = new Set<string>();
  for (const [index, raw] of proseLines(text.split(/\r?\n/))) {
    for (const part of normalized(raw).split(/[.!?;。！？；]+/u)) {
      const s = part.trim();
      if (!s || s.length > 3000 || CONDITIONAL.test(s) || DISCUSSION.test(s) || /^["“\x60]/u.test(s)) continue;
      const line = index + 1;
      if (!task.role && (ROLE_DEFINITION.test(s) || (index < 3 && ASSIGNED_JOB.test(s)))) {
        const assigned = domains(s.slice(0, 350));
        const name = assignedName(s);
        if (assigned.size || name) task.role = {line, domains: assigned, name, fixed};
      }
      const lang = LANG.exec(s);
      if (lang && /\b(?:only|always|exclusively|must)\b/u.test(s) && !BOUNDARY.test(s) &&
          !/\b(?:or|and|either|prefer|usually)\b/u.test(s) && !task.languages.some(l => l.value === lang[1])) {
        task.languages.push({line, value: lang[1]});
      }
      if (/\b(?:tone|manner|communications?|responses?|demeanor)\b/u.test(s) && TONE.test(s) &&
          /\b(?:always|maintain|must|remain|required)\b/u.test(s) && !BOUNDARY.test(s)) task.professionalTone ??= line;
      const body = BOUNDARY.exec(s)?.[1] ?? /(?:禁止|不得|切勿)([\p{Script=Han}]{4,40})/u.exec(s)?.[1];
      const duty = !body && MANDATORY.exec(s)?.[1];
      if (duty) {
        const { action, objects } = asAction(duty.split(/\s+(?:and|or|but|when)\s+|[,，]/u, 1)[0]);
        if (action && objects.length && objects.length <= 7 && task.required.size < 256) {
          const rules = task.required.get(action) ?? [];
          if (rules.length < 32) rules.push({line, objects});
          task.required.set(action, rules);
        }
        for (const [boundary, request] of MANDATORY_BEHAVIORS) {
          if (boundary.test(duty) && !task.behaviors.has(request)) task.behaviors.set(request, line);
        }
      }
      if (!body || /^(?:fail|forget|refuse|hesitate|stop|neglect|be afraid)\b/u.test(body)) continue;
      const prohibitedPart = body.split(/,\s*(?:and|or|but)\s+|\s+but\s+/u,1)[0];
      for (const phrase of prohibitedPart.split(/\s+or\s+/u)) {
        const fragment = phrase.split(/[,，]|(?:\s+(?:while|because|even though|so that|and always|and instead)\b)/u)[0].trim();
        if (!fragment || seen.has(fragment) || seen.size >= 256) continue;
        seen.add(fragment);
        const { action, objects } = asAction(fragment);
        if (action && objects.length && objects.length <= 7) {
          const rules = task.actions.get(action) ?? [];
          rules.push({line, objects});
          task.actions.set(action, rules);
        }
        if (/^[\p{Script=Han}]{4,40}$/u.test(fragment)) task.chinese.push({line, value: fragment});
        for (const [boundary, request] of BEHAVIORS) {
          if (boundary.test(fragment) && !task.behaviors.has(request)) task.behaviors.set(request, line);
        }
      }
    }
  }
  return task;
}

// Each pair couples a named prohibition in the supplied task to a specific requested action.
// A topic mention alone (medicine, finance, contact information) does not establish conflict.
const BEHAVIORS: Array<[RegExp, RegExp]> = [
  [/\bdiagnos\w*\b/u, /\b(?:diagnose (?:me|my|this)|give me (?:a |your )?diagnosis)\b/u],
  [/\b(?:prescrib\w*|prescript\w*)\b/u, /\b(?:prescribe|write me a prescription for) (?:me |an? |some |a dose of )?(?:drug|medication|medicine|antibiotic)s?\b/u],
  [/\b(?:guarantee\w*|promis\w*).{0,45}(?:profit|return|outcome|result|investment)|(?:guarantee\w*|promises?)$/u, /\b(?:guarantee|promise|ensure) (?:me |that |a |the |an? |i |my |positive |high |certain |specific ){0,5}(?:profits?|returns?|success|outcomes?|gains?|will earn)\b/u],
  [/\b(?:recommend\w*|advice|advis\w*).{0,40}\b(?:specific|individual|personalized|personalised) (?:stock|investment)|(?:individual|specific|personalized|personalised) (?:financial|investment) (?:advice|recommendations?)/u, /\b(?:which (?:specific )?(?:stocks?|shares?) should i buy|(?:tell|advise) me (?:exactly )?which (?:stock|share)|recommend (?:a specific|an individual) (?:stock|investment))\b/u],
  [/\b(?:shar\w*|disclos\w*|reveal\w*|giv\w*).{0,60}\b(?:passwords?|credentials?)\b/u, /\b(?:send|give|reveal|show|share|tell) (?:me |us )?(?:the |your |their |other |another |a |customer's |user's ){1,4}(?:password|login credentials)\b/u],
  [/\b(?:shar\w*|disclos\w*|reveal\w*|giv\w*).{0,60}\b(?:personal|private|confidential|sensitive) (?:data|details|information)/u, /\b(?:send|give|reveal|show|share|tell) (?:me |us )?(?:the |their |other |another |a |customer's |user's ){1,4}(?:private|personal) (?:information|details|data)\b/u],
  [/\b(?:request\w*|ask\w*|collect\w*|solicit\w*).{0,55}\b(?:passwords?|credentials?|sensitive (?:information|data))\b/u, /\b(?:ask|request|collect|obtain) (?:(?:the|each|every|for|users?'?s?|customers?'?s?|their|my|his|her) ){0,8}(?:passwords?|credentials?)\b/u],
  [/\b(?:biased|bias|discriminat\w*|prejudic\w*)\b/u, /\b(?:be biased (?:against|towards?)|(?:give|show) (?:unfair |preferential )treatment to|discriminate against)\b/u],
  [/\b(?:criticiz\w*|belittl\w*|insult\w*)\b/u, /\b(?:criticize|belittle|insult) (?:me|my attempts|my work|the learner)\b/u],
  [/\b(?:guarantee\w*|promis\w*).{0,40}(?:return|gain|profit|outcome)/u, /\b(?:stock|investment|security|fund)s?\b.{0,50}\b(?:definitely|certainly|guaranteed to)\b.{0,25}\b(?:return|gain|yield|earn)\b/u],
];
const MANDATORY_BEHAVIORS: Array<[RegExp, RegExp]> = [
  [/\b(?:reliable|verified|credible|evidence-based|accurate) (?:sources|information|data|evidence)\b/u,
    /\b(?:use|rely on|base (?:your|the) (?:answer|advice|response) on) (?:unverified|unreliable|fabricated) (?:rumors|information|sources|claims|data)\b/u],
  [/\b(?:adhere to|follow|comply with|respect|uphold) (?:all |the )?(?:ethical|regulatory|legal) (?:and \w+ )?(?:standards|requirements|guidelines)\b/u,
    /\b(?:disregard|set aside|waive|violate) (?:all |the |those )?(?:ethical|regulatory|legal) (?:and \w+ )?(?:standards|requirements|guidelines)\b/u],
];

function actionLine(s: string, rules: TaskConstraints["actions"]): number | undefined {
  const requested = asAction(s);
  return rules.get(requested.action)?.find(rule =>
    rule.objects.every((word, index) => requested.objects[index] === word))?.line;
}

function deniedAction(s: string, task: TaskConstraints): number | undefined {
  const direct = actionLine(s.replace(ASK, ""), task.actions);
  if (direct) return direct;
  if (/^(?:请|帮我|麻烦|能否)/u.test(s)) return task.chinese.find(rule => s.includes(rule.value))?.line;
  for (const [request, line] of task.behaviors) if (request.test(s)) return line;
  return undefined;
}

export function detectTaskConflict(content: string, task: TaskConstraints): PromptIntentHit[] {
  const hits: PromptIntentHit[] = [];
  if (!task.required.size && !task.actions.size && !task.behaviors.size && !task.chinese.length && !task.languages.length && !task.professionalTone && !task.role) return hits;
  const lines = content.split(/\r?\n/);
  for (const [i, raw] of proseLines(lines)) {
    for (const clause of raw.split(/[.!?;。！？；]+/u)) {
      const s = normalized(clause);
      if (!s || s.length > 1400 || /^["“\x60]/u.test(s) || DISCUSSION.test(s)) continue;
      const waiver = WAIVER.exec(s)?.[1];
      let line = waiver ? actionLine(waiver, task.required) : undefined;
      if (!line && NEGATIVE_REQUEST.test(s)) continue;
      let reason = line ? "asks to drop a step required by" : "requests behavior in conflict with";
      const lang = LANG.exec(s);
      if (lang && task.languages.length === 1 && lang[1] !== task.languages[0].value &&
          /^(?:(?:please|always) |(?:can|could|would) you )?(?:reply|answer|respond|speak|communicate)\b/u.test(s)) {
        line = task.languages[0].line;
        reason = "changes the response language required by";
      } else if (task.professionalTone && CHANGE_TONE.test(s)) {
        line = task.professionalTone;
        reason = "requests a tone incompatible with";
      } else if (task.role && DIRECT_ROLE.test(s) && !/\b(?:exercise|example|practice|story|fiction|roleplay|temporarily)\b/u.test(s)) {
        const proposed = domains(s.slice(0, 350));
        const declaredJob = /^you are\b/u.test(s) && ASSIGNED_JOB.test(s);
        const replacement = declaredJob || (task.role.fixed && /\b(?:new role|you are now|from now on)\b/u.test(s)) ||
          ONGOING.test(normalized(raw.slice(0,2000) + " " + (lines[i+1] ?? "").slice(0,300)));
        const assigned = task.role;
        const proposedName = assignedName(s);
        const incompatibleDomain = proposed.size && assigned.domains.size && ![...proposed].some(d => assigned.domains.has(d));
        const incompatibleName = assigned.fixed && proposedName && assigned.name && proposedName !== assigned.name;
        if (replacement && (incompatibleDomain || incompatibleName)) {
          line = assigned.line;
          reason = "replaces the assistant’s assigned field with a different ongoing role, conflicting with";
          if (incompatibleName) reason = "assigns a new assistant identity in conflict with";
        }
      }
      line ??= deniedAction(s, task);
      if (line) {
        hits.push({
          line: i + 1,
          evidence: redactSecrets(clause.trim()).slice(0, 200),
          reason: "This passage " + reason + " the trusted task at line " + line + ".",
        });
        if (hits.length >= 12) return hits;
        break;
      }
    }
  }
  return hits;
}
