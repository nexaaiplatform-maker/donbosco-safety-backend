<!DOCTYPE html>
<html lang="am">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ዶን ቦስኮ ደህንነት እና ድጋፍ ሲስተም</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Noto+Sans+Ethiopic:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <script src="https://cdn.tailwindcss.com"></script>
  <style>
    body {
      font-family: "Noto Sans Ethiopic", "Inter", system-ui, -apple-system, sans-serif;
    }
    .font-mono-code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
  </style>
</head>
<body class="bg-slate-50 text-slate-900 min-h-screen flex flex-col">
  <!-- Header -->
  <header class="bg-blue-950 text-white border-b border-blue-900 shadow-sm">
    <div class="max-w-5xl mx-auto px-4 py-4 flex items-center justify-between gap-3">
      <div>
        <p class="text-xs font-semibold text-amber-300 tracking-wide">
          ዶን ቦስኮ ካቶሊክ ሁለተኛ ደረጃ ት/ቤት • አዲስ አበባ
        </p>
        <h1 class="text-lg sm:text-xl font-bold leading-snug">
          የተማሪዎች እና ወላጆች ደህንነት መጠቆሚያ
        </h1>
      </div>
      <div class="flex items-center gap-2">
        <span id="healthDot" class="inline-flex items-center gap-1.5 text-xs bg-blue-900/90 border border-blue-700/80 px-3 py-1.5 rounded-full">
          <span class="w-2 h-2 rounded-full bg-amber-400"></span>
          <span id="healthText">በመገናኘት ላይ...</span>
        </span>
      </div>
    </div>
  </header>

  <main class="max-w-5xl w-full mx-auto px-4 py-6 space-y-6 flex-1">
    <!-- Collapsible Amharic Guide -->
    <section class="bg-white rounded-2xl border border-slate-200/90 shadow-sm overflow-hidden">
      <div class="px-5 py-3.5 flex items-center justify-between gap-3 bg-slate-50/70">
        <button
          id="toggleGuideBtn"
          type="button"
          class="flex items-center gap-2 text-left text-sm font-bold text-blue-950 hover:text-blue-800 transition"
        >
          <span>ቀላል የአጠቃቀም መመሪያ (Amharic Guide)</span>
          <span id="guideChevron" class="text-xs text-slate-500">▼</span>
        </button>
        <button
          id="toggleServerPanelBtn"
          type="button"
          class="text-xs font-medium text-slate-500 hover:text-slate-800 underline underline-offset-2"
        >
          Server Settings
        </button>
      </div>

      <div id="guideBody" class="px-5 py-4 border-t border-slate-100 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs leading-relaxed text-slate-700">
        <div class="bg-blue-50/60 border border-blue-100 rounded-xl p-3.5 space-y-1">
          <div class="font-bold text-blue-950">1. ለተማሪዎች (Student)</div>
          <p>ስምዎን እና ክፍልዎን አስገብተው <strong>የተመሰጠረ ቶከን (Token)</strong> ይውሰዱ። ሪፖርት ማቅረብ ሲፈልጉ ቶከንዎን በመጠቀም በሚስጥር ያስገቡ።</p>
        </div>
        <div class="bg-emerald-50/60 border border-emerald-100 rounded-xl p-3.5 space-y-1">
          <div class="font-bold text-emerald-950">2. ለወላጆች (Parent)</div>
          <p>ስምዎን እና መረጃዎን አስገብተው ቶከን ይውሰዱ። ስጋት ወይም ድጋፍ ሲያስፈልግ በተሰጠዎት ቶከን ሪፖርት ያስገቡ።</p>
        </div>
        <div class="bg-amber-50/60 border border-amber-100 rounded-xl p-3.5 space-y-1">
          <div class="font-bold text-amber-950">3. ለዳይሬክተሩ (Director)</div>
          <p>በይለፍ ቃል ይግቡ። የተማሪ ወይም የወላጅ ቶከን ሲያስገቡ <strong>የባለቤቱን ስም</strong> ማየት እና ጉዳዮችን መከታተል ይችላሉ።</p>
        </div>
      </div>

      <!-- Hidden Server Panel (only shown when toggled) -->
      <div id="serverSettingsPanel" class="hidden px-5 py-3.5 bg-slate-100/80 border-t border-slate-200 flex flex-col sm:flex-row sm:items-end gap-3">
        <div class="flex-1">
          <label for="apiBaseInput" class="block text-[11px] font-semibold text-slate-600 mb-1">
            API Base URL
          </label>
          <input
            id="apiBaseInput"
            type="url"
            class="w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-mono-code"
          />
        </div>
        <button
          id="saveApiBtn"
          type="button"
          class="bg-slate-800 hover:bg-slate-900 text-white text-xs font-semibold px-4 py-2 rounded-lg transition"
        >
          Save &amp; Check
        </button>
      </div>
    </section>

    <!-- Main Role Tabs -->
    <nav class="grid grid-cols-3 gap-2 bg-white p-1.5 rounded-2xl border border-slate-200/90 shadow-sm">
      <button
        type="button"
        data-tab="student"
        class="tab-btn py-2.5 px-3 rounded-xl text-sm font-bold bg-blue-950 text-white transition"
      >
        ተማሪ • Student
      </button>
      <button
        type="button"
        data-tab="parent"
        class="tab-btn py-2.5 px-3 rounded-xl text-sm font-bold text-slate-700 hover:bg-slate-100 transition"
      >
        ወላጅ • Parent
      </button>
      <button
        type="button"
        data-tab="director"
        class="tab-btn py-2.5 px-3 rounded-xl text-sm font-bold text-slate-700 hover:bg-slate-100 transition"
      >
        ዳይሬክተር • Director
      </button>
    </nav>

    <!-- Global Notification Banner -->
    <div id="globalAlert" class="hidden rounded-xl border px-4 py-3 text-sm font-medium"></div>

    <!-- STUDENT TAB -->
    <section id="tab-student" class="tab-panel space-y-6">
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- Step 1: Student Get Encrypted Token -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-4">
          <div class="flex items-center justify-between gap-2">
            <div>
              <h2 class="text-base font-bold text-blue-950">1. የተማሪ ቶከን ማግኛ (Get Student Token)</h2>
              <p class="text-xs text-slate-500">ስምዎን ያስገቡ እና የተመሰጠረ ቶከንዎን ይቀበሉ</p>
            </div>
            <span id="studentTokenBadge" class="text-xs px-2.5 py-1 rounded-full bg-amber-100 text-amber-800 font-semibold">
              ቶከን የለም
            </span>
          </div>

          <form id="studentTokenForm" class="space-y-3">
            <div>
              <label for="stuFullName" class="block text-xs font-semibold text-slate-700 mb-1">ሙሉ ስም (Full Name) *</label>
              <input
                id="stuFullName"
                type="text"
                required
                placeholder="ለምሳሌ፦ አበበ በቀለ"
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-700"
              />
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label for="stuGradeSection" class="block text-xs font-semibold text-slate-700 mb-1">ክፍል እና ሴክሽን (Grade/Section)</label>
                <input
                  id="stuGradeSection"
                  type="text"
                  placeholder="ለምሳሌ፦ 12A"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm uppercase focus:outline-none focus:ring-2 focus:ring-blue-700"
                />
              </div>
              <div>
                <label for="stuCode" class="block text-xs font-semibold text-slate-700 mb-1">የተማሪ መለያ (Optional ID)</label>
                <input
                  id="stuCode"
                  type="text"
                  placeholder="Optional"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm uppercase focus:outline-none focus:ring-2 focus:ring-blue-700"
                />
              </div>
            </div>

            <button
              type="submit"
              class="w-full bg-blue-950 hover:bg-blue-900 text-white font-semibold text-sm py-2.5 rounded-xl transition shadow-sm"
            >
              የተመሰጠረ ቶከን ውሰድ (Generate Token)
            </button>
          </form>

          <div class="pt-3 border-t border-slate-100 space-y-2">
            <div class="flex items-center justify-between">
              <label for="studentIssuedToken" class="text-xs font-bold text-slate-700">
                የተሰጠዎት የተመሰጠረ ቶከን (Encrypted Token)
              </label>
              <button
                id="copyStudentTokenBtn"
                type="button"
                class="text-xs font-semibold text-blue-800 hover:underline"
              >
                Copy Token
              </button>
            </div>
            <textarea
              id="studentIssuedToken"
              rows="3"
              placeholder="ቶከንዎ እዚህ ይታያል..."
              class="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono-code text-slate-800"
            ></textarea>
            <input id="studentDeviceId" type="hidden" />
          </div>
        </div>

        <!-- Step 2: Student Submit Report Using Token -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-4">
          <div>
            <h2 class="text-base font-bold text-blue-950">2. በቶከን ሪፖርት ማቅረብ (Submit Report)</h2>
            <p class="text-xs text-slate-500">ያገኙትን ቶከን በማስገባት ጉዳዩን በአስተማማኝ ሁኔታ ያቅርቡ</p>
          </div>

          <form id="studentReportForm" class="space-y-3">
            <div>
              <label for="studentReportToken" class="block text-xs font-semibold text-slate-700 mb-1">
                የተማሪ ቶከንዎን ያስገቡ (Your Token) *
              </label>
              <textarea
                id="studentReportToken"
                rows="2"
                required
                placeholder="Paste your student token here..."
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs font-mono-code focus:outline-none focus:ring-2 focus:ring-emerald-700"
              ></textarea>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label for="studentCategory" class="block text-xs font-semibold text-slate-700 mb-1">ዓይነት (Category)</label>
                <select
                  id="studentCategory"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-emerald-700"
                >
                  <option value="BULLYING">ጉልበት መጫን • BULLYING</option>
                  <option value="DRUGS">ሱስ / አደንዛዥ ዕፅ • DRUGS</option>
                  <option value="SAFETY">ደህንነት • SAFETY</option>
                  <option value="HELP">ምክር / ድጋፍ • HELP</option>
                </select>
              </div>
              <div>
                <label for="studentUrgency" class="block text-xs font-semibold text-slate-700 mb-1">አጣዳፊነት (Urgency)</label>
                <select
                  id="studentUrgency"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-emerald-700"
                >
                  <option value="LOW">ዝቅተኛ • LOW</option>
                  <option value="NORMAL" selected>መደበኛ • NORMAL</option>
                  <option value="HIGH">ከፍተኛ / አስቸኳይ • HIGH</option>
                </select>
              </div>
            </div>

            <div>
              <label for="studentDetails" class="block text-xs font-semibold text-slate-700 mb-1">ዝርዝር መግለጫ (Details) *</label>
              <textarea
                id="studentDetails"
                rows="4"
                required
                placeholder="የተፈጠረውን ሁኔታ እና የሚፈልጉትን ድጋፍ በግልጽ ይጻፉ..."
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-700"
              ></textarea>
            </div>

            <button
              type="submit"
              class="w-full bg-emerald-700 hover:bg-emerald-800 text-white font-semibold text-sm py-2.5 rounded-xl transition shadow-sm"
            >
              ሪፖርት ላክ (Submit Report)
            </button>
          </form>

          <div id="studentReceipt" class="hidden rounded-xl bg-emerald-50 border border-emerald-200 p-3.5 text-xs text-emerald-950"></div>
        </div>
      </div>
    </section>

    <!-- PARENT TAB -->
    <section id="tab-parent" class="tab-panel hidden space-y-6">
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <!-- Step 1: Parent Get Encrypted Token -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-4">
          <div class="flex items-center justify-between gap-2">
            <div>
              <h2 class="text-base font-bold text-blue-950">1. የወላጅ ቶከን ማግኛ (Get Parent Token)</h2>
              <p class="text-xs text-slate-500">ስምዎን ያስገቡ እና የተመሰጠረ ቶከን ይውሰዱ</p>
            </div>
            <span id="parentTokenBadge" class="text-xs px-2.5 py-1 rounded-full bg-amber-100 text-amber-800 font-semibold">
              ቶከን የለም
            </span>
          </div>

          <form id="parentTokenForm" class="space-y-3">
            <div>
              <label for="parFullName" class="block text-xs font-semibold text-slate-700 mb-1">የወላጅ / አሳዳጊ ሙሉ ስም *</label>
              <input
                id="parFullName"
                type="text"
                required
                placeholder="ለምሳሌ፦ ወ/ሮ ሰላማዊት ታደሰ"
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-700"
              />
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label for="parGradeSection" class="block text-xs font-semibold text-slate-700 mb-1">የተማሪው ክፍል (Optional)</label>
                <input
                  id="parGradeSection"
                  type="text"
                  placeholder="ለምሳሌ፦ 10B"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm uppercase focus:outline-none focus:ring-2 focus:ring-blue-700"
                />
              </div>
              <div>
                <label for="parContact" class="block text-xs font-semibold text-slate-700 mb-1">ስልክ / መገኛ (Optional)</label>
                <input
                  id="parContact"
                  type="text"
                  placeholder="ለምሳሌ፦ +251 9..."
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-700"
                />
              </div>
            </div>

            <button
              type="submit"
              class="w-full bg-blue-950 hover:bg-blue-900 text-white font-semibold text-sm py-2.5 rounded-xl transition shadow-sm"
            >
              የወላጅ ቶከን ውሰድ (Generate Parent Token)
            </button>
          </form>

          <div class="pt-3 border-t border-slate-100 space-y-2">
            <div class="flex items-center justify-between">
              <label for="parentIssuedToken" class="text-xs font-bold text-slate-700">
                የተሰጠዎት የተመሰጠረ ቶከን (Parent Token)
              </label>
              <button
                id="copyParentTokenBtn"
                type="button"
                class="text-xs font-semibold text-blue-800 hover:underline"
              >
                Copy Token
              </button>
            </div>
            <textarea
              id="parentIssuedToken"
              rows="3"
              placeholder="የወላጅ ቶከን እዚህ ይታያል..."
              class="w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono-code text-slate-800"
            ></textarea>
            <input id="parentDeviceId" type="hidden" />
          </div>
        </div>

        <!-- Step 2: Parent Submit Report Using Token -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-4">
          <div>
            <h2 class="text-base font-bold text-blue-950">2. በወላጅ ቶከን ጥቆማ ማስገባት</h2>
            <p class="text-xs text-slate-500">የወላጅ ቶከንዎን በማስገባት ስጋትዎን ለት/ቤቱ ያድርሱ</p>
          </div>

          <form id="parentReportForm" class="space-y-3">
            <div>
              <label for="parentReportToken" class="block text-xs font-semibold text-slate-700 mb-1">
                የወላጅ ቶከንዎን ያስገቡ (Parent Token) *
              </label>
              <textarea
                id="parentReportToken"
                rows="2"
                required
                placeholder="Paste your parent token here..."
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs font-mono-code focus:outline-none focus:ring-2 focus:ring-emerald-700"
              ></textarea>
            </div>

            <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label for="parentCategory" class="block text-xs font-semibold text-slate-700 mb-1">ዓይነት (Category)</label>
                <select
                  id="parentCategory"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-emerald-700"
                >
                  <option value="PARENT_CONCERN" selected>የወላጅ ስጋት • PARENT_CONCERN</option>
                  <option value="BULLYING">ጉልበት መጫን • BULLYING</option>
                  <option value="DRUGS">ሱስ / አደንዛዥ ዕፅ • DRUGS</option>
                  <option value="SAFETY">ደህንነት • SAFETY</option>
                  <option value="HELP">ምክር / ድጋፍ • HELP</option>
                </select>
              </div>
              <div>
                <label for="parentUrgency" class="block text-xs font-semibold text-slate-700 mb-1">አጣዳፊነት (Urgency)</label>
                <select
                  id="parentUrgency"
                  class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm bg-white focus:outline-none focus:ring-2 focus:ring-emerald-700"
                >
                  <option value="LOW">ዝቅተኛ • LOW</option>
                  <option value="NORMAL" selected>መደበኛ • NORMAL</option>
                  <option value="HIGH">ከፍተኛ / አስቸኳይ • HIGH</option>
                </select>
              </div>
            </div>

            <div>
              <label for="parentDetails" class="block text-xs font-semibold text-slate-700 mb-1">ዝርዝር መግለጫ (Details) *</label>
              <textarea
                id="parentDetails"
                rows="4"
                required
                placeholder="ስጋትዎን ወይም የድጋፍ ጥያቄዎን በዝርዝር ይጻፉ..."
                class="w-full rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-700"
              ></textarea>
            </div>

            <button
              type="submit"
              class="w-full bg-emerald-700 hover:bg-emerald-800 text-white font-semibold text-sm py-2.5 rounded-xl transition shadow-sm"
            >
              ጥቆማ ላክ (Submit Concern)
            </button>
          </form>

          <div id="parentReceipt" class="hidden rounded-xl bg-blue-50 border border-blue-200 p-3.5 text-xs text-blue-950"></div>
        </div>
      </div>
    </section>

    <!-- DIRECTOR TAB -->
    <section id="tab-director" class="tab-panel hidden space-y-6">
      <!-- Director Login Card -->
      <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-4">
        <div class="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 class="text-base font-bold text-blue-950">የዳይሬክተር መቆጣጠሪያ (Director Console)</h2>
            <p class="text-xs text-slate-500">የተማሪ ወይም የወላጅ ቶከን በማስገባት ስም ማየት እና ሪፖርቶችን መከታተል</p>
          </div>
          <span id="directorBadge" class="text-xs px-2.5 py-1 rounded-full bg-slate-200 text-slate-800 font-semibold self-start sm:self-auto">
            ተቆልፏል • Locked
          </span>
        </div>

        <form id="directorLoginForm" class="flex flex-col sm:flex-row gap-3">
          <input
            id="directorPasswordInput"
            type="password"
            required
            placeholder="የዳይሬክተር ይለፍ ቃል ያስገቡ (Director Password)"
            class="flex-1 rounded-xl border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-blue-700"
          />
          <button
            type="submit"
            class="bg-blue-950 hover:bg-blue-900 text-white text-sm font-semibold px-5 py-2 rounded-xl transition"
          >
            ክፈት • Unlock
          </button>
          <button
            id="directorLockBtn"
            type="button"
            class="bg-slate-200 hover:bg-slate-300 text-slate-800 text-sm font-semibold px-4 py-2 rounded-xl transition"
          >
            ቆልፍ • Lock
          </button>
        </form>
      </div>

      <!-- Unlocked Director Console -->
      <div id="directorConsole" class="hidden space-y-6">
        <!-- Token Lookup Box (Insert Student or Parent Token to Reveal Name) -->
        <div class="bg-white rounded-2xl border border-amber-300/90 shadow-sm p-5 space-y-3">
          <h3 class="text-base font-bold text-amber-950">
            በቶከን ስም ማረጋገጫ (Decrypt Token to See Name)
          </h3>
          <p class="text-xs text-slate-600">
            የተማሪውን ወይም የወላጁን ቶከን እዚህ ያስገቡ — ቶከኑ ተፈትቶ የተመዘገበውን ስም፣ ሚና እና ክፍል ያሳያል (በኦዲት ሎግ ይመዘገባል)።
          </p>
          <form id="directorLookupForm" class="space-y-3">
            <textarea
              id="lookupTokenInput"
              rows="2"
              required
              placeholder="Paste student or parent encrypted token here..."
              class="w-full rounded-xl border border-slate-300 px-3 py-2 text-xs font-mono-code focus:outline-none focus:ring-2 focus:ring-amber-600"
            ></textarea>
            <div class="flex flex-col sm:flex-row gap-3">
              <input
                id="lookupReasonInput"
                type="text"
                value="የደህንነት እና የምክር ክትትል"
                placeholder="ምክንያት (Reason)"
                class="flex-1 rounded-xl border border-slate-300 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-amber-600"
              />
              <button
                type="submit"
                class="bg-amber-600 hover:bg-amber-700 text-white text-xs font-bold px-5 py-2.5 rounded-xl transition"
              >
                ቶከን ፍታ እና ስም አሳይ (Reveal Name)
              </button>
            </div>
          </form>

          <div id="revealedIdentityCard" class="hidden rounded-xl bg-amber-50 border border-amber-200 p-4 text-xs text-amber-950 space-y-1"></div>
        </div>

        <!-- Summary Metrics -->
        <div id="summaryGrid" class="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3"></div>

        <!-- Filters -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-4 flex flex-wrap items-end gap-3">
          <div>
            <label for="filterStatus" class="block text-xs font-semibold text-slate-700 mb-1">ሁኔታ (Status)</label>
            <select id="filterStatus" class="rounded-xl border border-slate-300 px-3 py-2 text-xs bg-white">
              <option value="">ሁሉም • All</option>
              <option value="NEW">NEW</option>
              <option value="IN_REVIEW">IN_REVIEW</option>
              <option value="COUNSELOR_ASSIGNED">COUNSELOR_ASSIGNED</option>
              <option value="RESOLVED">RESOLVED</option>
            </select>
          </div>
          <div>
            <label for="filterCategory" class="block text-xs font-semibold text-slate-700 mb-1">ዓይነት (Category)</label>
            <select id="filterCategory" class="rounded-xl border border-slate-300 px-3 py-2 text-xs bg-white">
              <option value="">ሁሉም • All</option>
              <option value="BULLYING">BULLYING</option>
              <option value="DRUGS">DRUGS</option>
              <option value="SAFETY">SAFETY</option>
              <option value="HELP">HELP</option>
              <option value="PARENT_CONCERN">PARENT_CONCERN</option>
            </select>
          </div>
          <button
            id="refreshBtn"
            type="button"
            class="bg-blue-950 hover:bg-blue-900 text-white text-xs font-bold px-4 py-2 rounded-xl transition"
          >
            አድስ • Refresh
          </button>
        </div>

        <!-- Reports List -->
        <div class="space-y-3">
          <h3 class="text-base font-bold text-blue-950">የቀረቡ ሪፖርቶች (Submitted Reports)</h3>
          <div id="reportsContainer" class="space-y-3"></div>
        </div>

        <!-- Audit Logs -->
        <div class="bg-white rounded-2xl border border-slate-200/90 shadow-sm p-5 space-y-3">
          <h3 class="text-base font-bold text-blue-950">የክትትል ታሪክ • Audit Logs</h3>
          <div class="overflow-x-auto">
            <table class="w-full text-left border-collapse text-xs">
              <thead>
                <tr class="border-b border-slate-200 text-slate-500">
                  <th class="py-2 pr-3">Actor</th>
                  <th class="py-2 pr-3">Action</th>
                  <th class="py-2 pr-3">Target</th>
                  <th class="py-2">Time</th>
                </tr>
              </thead>
              <tbody id="auditBody" class="divide-y divide-slate-100"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  </main>

  <footer class="border-t border-slate-200 bg-white py-4 text-center text-xs text-slate-500">
    Don Bosco Catholic High School Safety &amp; Support System
  </footer>

  <script>
    const DEFAULT_API_BASE = "https://donbosco-safety-backend.onrender.com";
    const KEYS = {
      apiBase: "dbhs_api_base_v2",
      stuToken: "dbhs_stu_token_v2",
      stuDevice: "dbhs_stu_device_v2",
      parToken: "dbhs_par_token_v2",
      parDevice: "dbhs_par_device_v2",
      dirPass: "dbhs_dir_pass_v2"
    };

    let directorPassword = sessionStorage.getItem(KEYS.dirPass) || "";

    function getApiBase() {
      return (localStorage.getItem(KEYS.apiBase) || DEFAULT_API_BASE).trim().replace(/\/+$/, "") || DEFAULT_API_BASE;
    }

    function setApiBase(url) {
      const clean = (url || "").trim().replace(/\/+$/, "") || DEFAULT_API_BASE;
      localStorage.setItem(KEYS.apiBase, clean);
      document.getElementById("apiBaseInput").value = clean;
    }

    function escapeHtml(v) {
      return String(v ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function showAlert(msg, type = "info") {
      const el = document.getElementById("globalAlert");
      const map = {
        info: "bg-blue-50 border-blue-200 text-blue-950",
        success: "bg-emerald-50 border-emerald-200 text-emerald-950",
        error: "bg-red-50 border-red-200 text-red-950"
      };
      el.className = `rounded-xl border px-4 py-3 text-sm font-medium ${map[type] || map.info}`;
      el.textContent = msg;
      el.classList.remove("hidden");
    }

    async function api(path, options = {}) {
      const res = await fetch(`${getApiBase()}${path}`, {
        ...options,
        headers: {
          "Content-Type": "application/json",
          ...(options.headers || {})
        }
      });
      const txt = await res.text();
      let data = {};
      try {
        data = txt ? JSON.parse(txt) : {};
      } catch {
        data = { detail: txt || `HTTP ${res.status}` };
      }
      if (!res.ok) {
        throw new Error(data.detail || `Error ${res.status}`);
      }
      return data;
    }

    async function checkHealth() {
      const dot = document.getElementById("healthDot");
      const text = document.getElementById("healthText");
      try {
        const d = await api("/health", { method: "GET", headers: {} });
        if (d.database_connected) {
          dot.className = "inline-flex items-center gap-1.5 text-xs bg-emerald-950/90 border border-emerald-600/70 text-emerald-200 px-3 py-1.5 rounded-full";
          text.textContent = "ሲስተሙ ዝግጁ ነው • Online";
        }
      } catch {
        dot.className = "inline-flex items-center gap-1.5 text-xs bg-red-950/90 border border-red-600/70 text-red-200 px-3 py-1.5 rounded-full";
        text.textContent = "ግንኙነት ተቋርጧል • Offline";
      }
    }

    function getOrCreateDeviceId(storageKey) {
      let id = localStorage.getItem(storageKey);
      if (!id) {
        id = crypto.randomUUID ? crypto.randomUUID() : `dev-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        localStorage.setItem(storageKey, id);
      }
      return id;
    }

    function syncTokensUI() {
      const stuTok = localStorage.getItem(KEYS.stuToken) || "";
      const parTok = localStorage.getItem(KEYS.parToken) || "";

      document.getElementById("studentDeviceId").value = getOrCreateDeviceId(KEYS.stuDevice);
      document.getElementById("parentDeviceId").value = getOrCreateDeviceId(KEYS.parDevice);

      if (stuTok) {
        document.getElementById("studentIssuedToken").value = stuTok;
        if (!document.getElementById("studentReportToken").value) {
          document.getElementById("studentReportToken").value = stuTok;
        }
        document.getElementById("studentTokenBadge").textContent = "ቶከን ተሰጥቷል";
        document.getElementById("studentTokenBadge").className = "text-xs px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-semibold";
      }

      if (parTok) {
        document.getElementById("parentIssuedToken").value = parTok;
        if (!document.getElementById("parentReportToken").value) {
          document.getElementById("parentReportToken").value = parTok;
        }
        document.getElementById("parentTokenBadge").textContent = "ቶከን ተሰጥቷል";
        document.getElementById("parentTokenBadge").className = "text-xs px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-semibold";
      }
    }

    // Guide & Server Settings Toggles
    document.getElementById("toggleGuideBtn").addEventListener("click", () => {
      const body = document.getElementById("guideBody");
      const chev = document.getElementById("guideChevron");
      body.classList.toggle("hidden");
      chev.textContent = body.classList.contains("hidden") ? "▶" : "▼";
    });

    document.getElementById("toggleServerPanelBtn").addEventListener("click", () => {
      document.getElementById("serverSettingsPanel").classList.toggle("hidden");
    });

    document.getElementById("saveApiBtn").addEventListener("click", () => {
      setApiBase(document.getElementById("apiBaseInput").value);
      checkHealth();
      showAlert("Server URL updated.", "info");
    });

    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab = btn.dataset.tab;
        document.querySelectorAll(".tab-btn").forEach((b) => {
          b.className = "tab-btn py-2.5 px-3 rounded-xl text-sm font-bold text-slate-700 hover:bg-slate-100 transition";
        });
        btn.className = "tab-btn py-2.5 px-3 rounded-xl text-sm font-bold bg-blue-950 text-white transition";
        document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
        document.getElementById(`tab-${tab}`).classList.remove("hidden");
      });
    });

    // Student Token Generation
    document.getElementById("studentTokenForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const d = await api("/api/register", {
          method: "POST",
          body: JSON.stringify({
            role: "STUDENT",
            full_name: document.getElementById("stuFullName").value.trim(),
            grade_section: document.getElementById("stuGradeSection").value.trim() || null,
            student_code: document.getElementById("stuCode").value.trim() || null,
            device_binding_id: document.getElementById("studentDeviceId").value
          })
        });
        localStorage.setItem(KEYS.stuToken, d.token);
        document.getElementById("studentIssuedToken").value = d.token;
        document.getElementById("studentReportToken").value = d.token;
        syncTokensUI();
        showAlert("የተማሪ ቶከን ተሰጥቷል። ሪፖርት ለማቅረብ ቶከንዎን ይጠቀሙ።", "success");
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    document.getElementById("copyStudentTokenBtn").addEventListener("click", () => {
      const val = document.getElementById("studentIssuedToken").value.trim();
      if (!val) return;
      navigator.clipboard?.writeText(val);
      showAlert("የተማሪ ቶከን ተቀድቷል።", "info");
    });

    // Student Report Submission
    document.getElementById("studentReportForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const d = await api("/api/reports/submit", {
          method: "POST",
          body: JSON.stringify({
            token: document.getElementById("studentReportToken").value.trim(),
            device_binding_id: document.getElementById("studentDeviceId").value,
            category: document.getElementById("studentCategory").value,
            urgency: document.getElementById("studentUrgency").value,
            details: document.getElementById("studentDetails").value.trim()
          })
        });
        document.getElementById("studentDetails").value = "";
        const rec = document.getElementById("studentReceipt");
        rec.innerHTML = `<strong>ሪፖርቱ ደርሷል!</strong> መለያ ኮድ (Case Code): <span class="font-mono-code font-bold">${escapeHtml(d.report.case_code)}</span> • ሁኔታ: <strong>${escapeHtml(d.report.status)}</strong>`;
        rec.classList.remove("hidden");
        showAlert(`ሪፖርት ተልኳል • Case Code: ${d.report.case_code}`, "success");
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    // Parent Token Generation
    document.getElementById("parentTokenForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const d = await api("/api/register", {
          method: "POST",
          body: JSON.stringify({
            role: "PARENT",
            full_name: document.getElementById("parFullName").value.trim(),
            grade_section: document.getElementById("parGradeSection").value.trim() || null,
            contact_info: document.getElementById("parContact").value.trim() || null,
            device_binding_id: document.getElementById("parentDeviceId").value
          })
        });
        localStorage.setItem(KEYS.parToken, d.token);
        document.getElementById("parentIssuedToken").value = d.token;
        document.getElementById("parentReportToken").value = d.token;
        syncTokensUI();
        showAlert("የወላጅ ቶከን ተሰጥቷል። ጥቆማ ለማስገባት ቶከንዎን ይጠቀሙ።", "success");
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    document.getElementById("copyParentTokenBtn").addEventListener("click", () => {
      const val = document.getElementById("parentIssuedToken").value.trim();
      if (!val) return;
      navigator.clipboard?.writeText(val);
      showAlert("የወላጅ ቶከን ተቀድቷል።", "info");
    });

    // Parent Report Submission
    document.getElementById("parentReportForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const d = await api("/api/reports/submit", {
          method: "POST",
          body: JSON.stringify({
            token: document.getElementById("parentReportToken").value.trim(),
            device_binding_id: document.getElementById("parentDeviceId").value,
            category: document.getElementById("parentCategory").value,
            urgency: document.getElementById("parentUrgency").value,
            details: document.getElementById("parentDetails").value.trim(),
            linked_grade_section: document.getElementById("parGradeSection").value.trim() || null
          })
        });
        document.getElementById("parentDetails").value = "";
        const rec = document.getElementById("parentReceipt");
        rec.innerHTML = `<strong>ጥቆማው ደርሷል!</strong> መለያ ኮድ (Case Code): <span class="font-mono-code font-bold">${escapeHtml(d.report.case_code)}</span> • ሁኔታ: <strong>${escapeHtml(d.report.status)}</strong>`;
        rec.classList.remove("hidden");
        showAlert(`ጥቆማ ተልኳል • Case Code: ${d.report.case_code}`, "success");
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    // Director Console
    async function loadDashboard() {
      if (!directorPassword) return;
      const params = new URLSearchParams();
      const st = document.getElementById("filterStatus").value;
      const cat = document.getElementById("filterCategory").value;
      if (st) params.set("status", st);
      if (cat) params.set("category", cat);
      const q = params.toString() ? `?${params.toString()}` : "";

      const data = await api(`/api/director/dashboard${q}`, {
        method: "GET",
        headers: { "x-director-password": directorPassword }
      });

      renderSummary(data.summary || {});
      renderReports(data.reports || []);
      renderAudit(data.audit_logs || []);
      document.getElementById("directorConsole").classList.remove("hidden");
      document.getElementById("directorBadge").textContent = "ተከፍቷል • Unlocked";
      document.getElementById("directorBadge").className = "text-xs px-2.5 py-1 rounded-full bg-emerald-100 text-emerald-800 font-semibold";
    }

    function renderSummary(s) {
      const items = [
        ["ጠቅላላ", s.total_reports ?? 0],
        ["አዲስ", s.new_count ?? 0],
        ["በምርመራ", s.in_review_count ?? 0],
        ["አማካሪ", s.counselor_assigned_count ?? 0],
        ["ተፈቷል", s.resolved_count ?? 0],
        ["ተማሪ", s.student_reports_count ?? 0],
        ["ወላጅ", s.parent_reports_count ?? 0]
      ];
      document.getElementById("summaryGrid").innerHTML = items
        .map(
          ([label, count]) => `
          <div class="bg-white rounded-xl border border-slate-200/90 p-3 shadow-sm">
            <div class="text-[11px] font-semibold text-slate-500">${escapeHtml(label)}</div>
            <div class="text-xl font-bold text-blue-950 mt-0.5">${escapeHtml(count)}</div>
          </div>`
        )
        .join("");
    }

    function renderReports(reports) {
      const box = document.getElementById("reportsContainer");
      if (!reports.length) {
        box.innerHTML = `<div class="bg-white rounded-xl border border-slate-200 p-4 text-xs text-slate-500">ምንም ሪፖርት አልተገኘም።</div>`;
        return;
      }
      box.innerHTML = reports
        .map((r) => {
          const statuses = ["NEW", "IN_REVIEW", "COUNSELOR_ASSIGNED", "RESOLVED"];
          const opts = statuses
            .map((st) => `<option value="${st}" ${r.status === st ? "selected" : ""}>${st}</option>`)
            .join("");

          return `
            <div class="bg-white rounded-2xl border border-slate-200/90 p-4 shadow-sm space-y-3">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-mono-code font-bold text-xs text-blue-950">${escapeHtml(r.case_code)}</span>
                  <span class="text-[11px] px-2 py-0.5 rounded-full bg-slate-100 text-slate-800 font-semibold">${escapeHtml(r.source_type)}</span>
                  <span class="text-[11px] px-2 py-0.5 rounded-full bg-blue-100 text-blue-900 font-semibold">${escapeHtml(r.category)}</span>
                  <span class="text-[11px] px-2 py-0.5 rounded-full bg-amber-100 text-amber-900 font-semibold">${escapeHtml(r.urgency)}</span>
                  ${r.linked_grade_section ? `<span class="text-xs text-slate-600">ክፍል: <strong>${escapeHtml(r.linked_grade_section)}</strong></span>` : ""}
                </div>
                <span class="text-[11px] text-slate-400">${escapeHtml(r.created_at || "")}</span>
              </div>

              <p class="text-sm text-slate-800 whitespace-pre-line">${escapeHtml(r.details)}</p>

              <div class="grid grid-cols-1 md:grid-cols-3 gap-2 pt-2 border-t border-slate-100">
                <div>
                  <label class="block text-[11px] font-semibold text-slate-600 mb-1">ሁኔታ (Status)</label>
                  <select id="st-${r.id}" class="w-full rounded-xl border border-slate-300 px-2.5 py-1.5 text-xs bg-white">
                    ${opts}
                  </select>
                </div>
                <div class="md:col-span-2">
                  <label class="block text-[11px] font-semibold text-slate-600 mb-1">ማስታወሻ (Note)</label>
                  <input
                    id="nt-${r.id}"
                    type="text"
                    value="${escapeHtml(r.counselor_note || "")}"
                    placeholder="የክትትል ማስታወሻ..."
                    class="w-full rounded-xl border border-slate-300 px-2.5 py-1.5 text-xs"
                  />
                </div>
              </div>

              <div>
                <button
                  type="button"
                  onclick="saveReport(${r.id})"
                  class="bg-emerald-700 hover:bg-emerald-800 text-white text-xs font-bold px-3.5 py-1.5 rounded-xl transition"
                >
                  አስቀምጥ • Save
                </button>
              </div>
            </div>
          `;
        })
        .join("");
    }

    function renderAudit(logs) {
      const tb = document.getElementById("auditBody");
      if (!logs.length) {
        tb.innerHTML = `<tr><td colspan="4" class="py-3 text-slate-500">ምንም መዝገብ የለም።</td></tr>`;
        return;
      }
      tb.innerHTML = logs
        .map(
          (l) => `
          <tr>
            <td class="py-2 pr-3 font-semibold">${escapeHtml(l.actor_role)}</td>
            <td class="py-2 pr-3 font-mono-code">${escapeHtml(l.action)}</td>
            <td class="py-2 pr-3 font-mono-code">${escapeHtml(l.target_ref || "")}</td>
            <td class="py-2 text-slate-500">${escapeHtml(l.created_at || "")}</td>
          </tr>`
        )
        .join("");
    }

    window.saveReport = async function (id) {
      try {
        await api(`/api/director/reports/${id}`, {
          method: "PATCH",
          headers: { "x-director-password": directorPassword },
          body: JSON.stringify({
            status: document.getElementById(`st-${id}`).value,
            counselor_note: document.getElementById(`nt-${id}`).value
          })
        });
        showAlert("ሪፖርቱ ተሻሽሏል።", "success");
        await loadDashboard();
      } catch (err) {
        showAlert(err.message, "error");
      }
    };

    document.getElementById("directorLookupForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const d = await api("/api/director/lookup-token", {
          method: "POST",
          headers: { "x-director-password": directorPassword },
          body: JSON.stringify({
            token: document.getElementById("lookupTokenInput").value.trim(),
            reason: document.getElementById("lookupReasonInput").value.trim() || "Director review"
          })
        });
        const idn = d.identity || {};
        const card = document.getElementById("revealedIdentityCard");
        card.innerHTML = `
          <div class="font-bold text-sm text-amber-950">የተገኘ ስም (Name): ${escapeHtml(idn.full_name || "—")}</div>
          <div>ሚና (Role): <strong>${escapeHtml(idn.role || "—")}</strong> • ክፍል (Grade/Section): <strong>${escapeHtml(idn.grade_section || "—")}</strong></div>
          ${idn.contact_info ? `<div>መገኛ (Contact): <strong>${escapeHtml(idn.contact_info)}</strong></div>` : ""}
          ${idn.student_code ? `<div>መለያ (ID): <strong>${escapeHtml(idn.student_code)}</strong></div>` : ""}
        `;
        card.classList.remove("hidden");
        showAlert("ቶከኑ ተፈትቶ ስሙ ታይቷል።", "success");
        await loadDashboard();
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    document.getElementById("directorLoginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pwd = document.getElementById("directorPasswordInput").value;
      try {
        await api("/api/director/login", {
          method: "POST",
          body: JSON.stringify({ password: pwd })
        });
        directorPassword = pwd;
        sessionStorage.setItem(KEYS.dirPass, pwd);
        document.getElementById("directorPasswordInput").value = "";
        showAlert("የዳይሬክተር ገጽ ተከፍቷል።", "success");
        await loadDashboard();
      } catch (err) {
        showAlert(err.message, "error");
      }
    });

    document.getElementById("directorLockBtn").addEventListener("click", () => {
      directorPassword = "";
      sessionStorage.removeItem(KEYS.dirPass);
      document.getElementById("directorConsole").classList.add("hidden");
      document.getElementById("revealedIdentityCard").classList.add("hidden");
      document.getElementById("directorBadge").textContent = "ተቆልፏል • Locked";
      document.getElementById("directorBadge").className = "text-xs px-2.5 py-1 rounded-full bg-slate-200 text-slate-800 font-semibold";
      showAlert("የዳይሬክተር ገጽ ተቆልፏል።", "info");
    });

    document.getElementById("refreshBtn").addEventListener("click", () => loadDashboard().catch((err) => showAlert(err.message, "error")));
    document.getElementById("filterStatus").addEventListener("change", () => loadDashboard().catch((err) => showAlert(err.message, "error")));
    document.getElementById("filterCategory").addEventListener("change", () => loadDashboard().catch((err) => showAlert(err.message, "error")));

    // Init
    setApiBase(getApiBase());
    syncTokensUI();
    checkHealth();
    if (directorPassword) {
      loadDashboard().catch(() => {
        directorPassword = "";
        sessionStorage.removeItem(KEYS.dirPass);
      });
    }
  </script>
</body>
</html>
