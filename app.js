const rawInput = document.querySelector("#rawInput");
const loadSampleButton = document.querySelector("#loadSampleButton");
const analyzeButton = document.querySelector("#analyzeButton");
const aiAnalyzeButton = document.querySelector("#aiAnalyzeButton");
const resetButton = document.querySelector("#resetButton");
const totalCount = document.querySelector("#totalCount");
const criticalCount = document.querySelector("#criticalCount");
const highCount = document.querySelector("#highCount");
const riskScore = document.querySelector("#riskScore");
const riskStatus = document.querySelector("#riskStatus");
const resultTableBody = document.querySelector("#resultTableBody");
const statusPanel = document.querySelector(".status-panel span:last-child");
const severityChartCanvas = document.querySelector("#severityChart");
const categoryChartCanvas = document.querySelector("#categoryChart");
const apiKeyInput = document.querySelector("#apiKeyInput");
const saveApiKeyButton = document.querySelector("#saveApiKeyButton");
const deleteApiKeyButton = document.querySelector("#deleteApiKeyButton");
const copyJsonButton = document.querySelector("#copyJsonButton");
const apiKeyStatus = document.querySelector("#apiKeyStatus");
const analysisNotice = document.querySelector("#analysisNotice");

let severityChart = null;
let categoryChart = null;
let latestAnalysisResults = [];
const API_KEY_STORAGE_NAME = "securex_api_key";
const MODEL_NAME = "gpt-4o-mini";

// 브라우저가 로컬 txt 파일 읽기를 막을 때 사용할 대체 샘플 데이터입니다.
const fallbackSampleText = `[2026-05-26 14:22:05] [ERROR] [SecureX-Auth] DB_CONNECTION_REFUSED - 직원 정보 데이터베이스 조회에 실패했습니다.
[2026-05-26 14:22:05] [ERROR] [SecureX-Core] AUTH_FAIL - 인증 실패로 정책 차단이 적용되었습니다.
VOC: 금일 오후부터 일부 개발자가 사내망 인증에 반복 실패하고 있습니다.

[2026-05-26 15:04:20] [ERROR] [SecureX-Agent] AGENT_OFFLINE - 관리 콘솔에서 에이전트가 오프라인으로 표시됩니다.
VOC: 특정 지점 PC의 Agent 상태가 회색으로 표시되고 정책이 정상 반영되지 않습니다.

[2026-05-26 15:31:09] [ERROR] [SecureX-Policy] POLICY_DELAY - 업데이트된 제어 정책이 12개 엔드포인트에 적용되지 않았습니다.
VOC: 부서 이동 이후 일부 사용자에게 이전 정책이 계속 적용되는 것 같습니다.`;

// 기술 VOC와 에러 로그를 임시 분석하기 위한 키워드 기반 분류 기준입니다.
const classificationRules = [
  {
    category: "AUTH",
    categoryLabel: "인증/접근 제어",
    codes: {
      AUTH_FAIL: {
        severity: "HIGH",
        summary: "인증 실패 발생",
        action: "인증 로그와 접근 제어 정책을 확인하세요."
      },
      CERT_EXPIRED: {
        severity: "HIGH",
        summary: "인증서 만료 발생",
        action: "인증서 유효 기간과 갱신 상태를 확인하세요."
      },
      MFA_BYPASS: {
        severity: "CRITICAL",
        summary: "다중 인증 우회 의심",
        action: "MFA 정책과 우회 이력을 즉시 점검하세요."
      },
      TOKEN_INVALID: {
        severity: "MEDIUM",
        summary: "유효하지 않은 토큰 감지",
        action: "토큰 발급 이력과 세션 만료 정책을 확인하세요."
      }
    }
  },
  {
    category: "ENDPOINT",
    categoryLabel: "단말/에이전트",
    codes: {
      AGENT_OFFLINE: {
        severity: "HIGH",
        summary: "에이전트 오프라인 발생",
        action: "Agent 서비스 상태와 관리 서버 통신을 확인하세요."
      },
      AGENT_CRASH: {
        severity: "HIGH",
        summary: "에이전트 비정상 종료 발생",
        action: "Agent crash dump와 최근 업데이트 이력을 확인하세요."
      },
      BSOD_REPORTED: {
        severity: "MEDIUM",
        summary: "단말 블루스크린 보고",
        action: "단말 이벤트 로그와 드라이버 충돌 여부를 확인하세요."
      }
    }
  },
  {
    category: "POLICY",
    categoryLabel: "정책/설정",
    codes: {
      POLICY_DELAY: {
        severity: "HIGH",
        summary: "정책 반영 지연 발생",
        action: "정책 배포 큐와 그룹 매핑 상태를 확인하세요."
      },
      POLICY_VIOLATION: {
        severity: "HIGH",
        summary: "정책 위반 이벤트 발생",
        action: "위반 정책과 대상 단말의 적용 상태를 확인하세요."
      },
      CONFIG_ERROR: {
        severity: "MEDIUM",
        summary: "설정 오류 발생",
        action: "최근 설정 변경 내역과 필수 값을 검토하세요."
      }
    }
  },
  {
    category: "NETWORK",
    categoryLabel: "네트워크/연결",
    codes: {
      TIMEOUT: {
        severity: "MEDIUM",
        summary: "네트워크 타임아웃 발생",
        action: "서버 응답 시간과 중간 네트워크 구간을 확인하세요."
      },
      CONNECTION_RESET: {
        severity: "MEDIUM",
        summary: "연결 재설정 발생",
        action: "방화벽, 프록시, 세션 종료 정책을 확인하세요."
      },
      DNS_FAIL: {
        severity: "MEDIUM",
        summary: "DNS 조회 실패 발생",
        action: "DNS 서버 상태와 도메인 해석 경로를 확인하세요."
      },
      PACKET_LOSS: {
        severity: "LOW",
        summary: "패킷 손실 감지",
        action: "네트워크 품질과 회선 상태를 확인하세요."
      }
    }
  },
  {
    category: "WEB",
    categoryLabel: "웹/CWP/차단",
    codes: {
      CWP_REDIRECT_FAIL: {
        severity: "HIGH",
        summary: "CWP 리다이렉트 실패 발생",
        action: "CWP URL, 인증 흐름, 리다이렉트 정책을 확인하세요."
      },
      SSL_CERT_WARNING: {
        severity: "MEDIUM",
        summary: "SSL 인증서 경고 발생",
        action: "웹 인증서 체인과 신뢰 저장소 상태를 확인하세요."
      },
      WEB_BLOCK: {
        severity: "LOW",
        summary: "웹 차단 이벤트 발생",
        action: "차단 정책과 예외 처리 필요 여부를 확인하세요."
      }
    }
  },
  {
    category: "EDR",
    categoryLabel: "위협 탐지/대응",
    codes: {
      EDR_THREAT_DETECTED: {
        severity: "CRITICAL",
        summary: "EDR 위협 탐지 발생",
        action: "탐지 상세와 격리 상태를 즉시 확인하세요."
      },
      PROCESS_TERMINATED: {
        severity: "HIGH",
        summary: "의심 프로세스 종료 발생",
        action: "종료된 프로세스의 실행 경로와 행위 이력을 확인하세요."
      },
      FILE_DELETED: {
        severity: "HIGH",
        summary: "의심 파일 삭제 발생",
        action: "삭제 파일의 해시, 원본 경로, 탐지 근거를 확인하세요."
      }
    }
  },
  {
    category: "SYSTEM",
    categoryLabel: "시스템/서버",
    codes: {
      DB_CONNECTION_REFUSED: {
        severity: "CRITICAL",
        summary: "DB 연결 거부 발생",
        action: "DB 서비스 상태, 접속 제한, 인증 서버 연결 정보를 확인하세요."
      },
      MEMORY_OVERFLOW: {
        severity: "CRITICAL",
        summary: "메모리 오버플로우 발생",
        action: "서버 메모리 사용량과 장애 직전 프로세스를 확인하세요."
      }
    }
  }
];

const errorCodeIndex = classificationRules.reduce((index, rule) => {
  Object.entries(rule.codes).forEach(([errorCode, detail]) => {
    index[errorCode] = {
      ...detail,
      category: rule.category,
      categoryLabel: rule.categoryLabel,
      errorCode
    };
  });

  return index;
}, {});

const severityWeights = {
  CRITICAL: 10,
  HIGH: 5,
  MEDIUM: 2,
  LOW: 1
};

const severityOrder = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3
};

const severityColors = {
  CRITICAL: "#EF4444",
  HIGH: "#F97316",
  MEDIUM: "#EAB308",
  LOW: "#22C55E"
};

const chartTextColor = "#d9e5f7";
const chartGridColor = "rgba(151, 168, 194, 0.18)";

async function loadSampleData() {
  statusPanel.textContent = "샘플 로딩";

  if (window.location.protocol === "file:") {
    rawInput.value = fallbackSampleText;
    statusPanel.textContent = "입력 완료";
    return;
  }

  try {
    const response = await fetch("securex_voc_logs_sample.txt");

    if (!response.ok) {
      throw new Error("샘플 파일을 읽을 수 없습니다.");
    }

    rawInput.value = await response.text();
  } catch (error) {
    rawInput.value = fallbackSampleText;
  }

  statusPanel.textContent = "입력 완료";
}

function runMockAnalysis() {
  const inputText = rawInput.value.trim();

  if (!inputText) {
    analysisNotice.textContent = "분석할 VOC 또는 에러 로그 원문을 입력하세요.";
    alert("분석할 VOC 또는 에러 로그 원문을 입력하세요.");
    rawInput.focus();
    return;
  }

  const analysisResults = prepareAnalysisResults(analyzeLogByKeywords(inputText));

  latestAnalysisResults = analysisResults;
  updateSummaryCards(analysisResults);
  statusPanel.textContent = "임시 분석 완료";
  analysisNotice.textContent = "API를 사용하지 않는 데모 분석입니다.";
  renderTable(analysisResults);
  renderCharts(analysisResults);
}

async function runAiAnalysis() {
  const inputText = rawInput.value.trim();
  const apiKey = localStorage.getItem(API_KEY_STORAGE_NAME);

  if (!inputText) {
    analysisNotice.textContent = "분석할 VOC 또는 에러 로그 원문을 입력하세요.";
    alert("분석할 VOC 또는 에러 로그 원문을 입력하세요.");
    rawInput.focus();
    return;
  }

  if (!apiKey) {
    analysisNotice.textContent = "AI 분석을 실행하려면 OpenAI API Key를 먼저 저장하세요.";
    alert("저장된 OpenAI API Key가 없습니다.");
    apiKeyInput.focus();
    return;
  }

  statusPanel.textContent = "AI 분석 중";
  aiAnalyzeButton.disabled = true;
  analysisNotice.textContent = "AI 분석 중입니다...";

  try {
    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`
      },
      body: JSON.stringify({
        model: MODEL_NAME,
        input: createAiAnalysisPrompt(inputText)
      })
    });

    if (!response.ok) {
      throw new Error(getOpenAiErrorMessage(response.status));
    }

    const data = await response.json();
    const analysisResults = prepareAnalysisResults(parseAiAnalysisResults(extractResponseText(data)));

    latestAnalysisResults = analysisResults;
    updateSummaryCards(analysisResults);
    renderTable(analysisResults);
    renderCharts(analysisResults);
    statusPanel.textContent = "AI 분석 완료";
    analysisNotice.textContent = "OpenAI API를 사용한 AI 분석 결과입니다.";
  } catch (error) {
    statusPanel.textContent = "AI 분석 실패";
    const message = getUserErrorMessage(error);
    analysisNotice.textContent = message;
    alert(message);
  } finally {
    aiAnalyzeButton.disabled = false;
  }
}

function getOpenAiErrorMessage(status) {
  if (status === 401) {
    return "API Key가 유효하지 않습니다.";
  }

  if (status === 429) {
    return "API 호출 한도를 초과했습니다. 잠시 후 다시 시도해 주세요.";
  }

  if (status >= 500) {
    return "OpenAI 서버 오류입니다. 잠시 후 다시 시도해 주세요.";
  }

  return "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
}

function getUserErrorMessage(error) {
  const message = error.message || "";
  const allowedMessages = [
    "API Key가 유효하지 않습니다.",
    "API 호출 한도를 초과했습니다. 잠시 후 다시 시도해 주세요.",
    "OpenAI 서버 오류입니다. 잠시 후 다시 시도해 주세요.",
    "AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.",
    "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요."
  ];

  return allowedMessages.includes(message)
    ? message
    : "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
}

function createAiAnalysisPrompt(inputText) {
  return `
SecureX 기술 VOC 및 에러 로그를 분석해 주세요.
반드시 JSON 배열만 반환하고, 마크다운 코드블록, 설명 문장, 주석은 포함하지 마세요.
분석할 항목이 없으면 빈 배열 []만 반환하세요.

분류 카테고리:
- AUTH: 인증/접근 제어
- ENDPOINT: 단말/에이전트
- POLICY: 정책/설정
- NETWORK: 네트워크/연결
- WEB: 웹/CWP/차단
- EDR: 위협 탐지/대응
- SYSTEM: 시스템/서버

위험도는 CRITICAL, HIGH, MEDIUM, LOW 중 하나만 사용하세요.
결과 객체 형식:
{
  "id": 1,
  "severity": "HIGH",
  "category": "AUTH",
  "categoryLabel": "인증/접근 제어",
  "errorCode": "AUTH_FAIL",
  "summary": "인증 실패 발생",
  "affectedCount": 1,
  "action": "인증 로그 확인",
  "rawText": "원본 로그 일부"
}

분석 대상 원문:
${inputText}
`.trim();
}

function extractResponseText(data) {
  if (data.output_text) {
    return data.output_text;
  }

  return (data.output || [])
    .flatMap((item) => item.content || [])
    .map((content) => content.text || "")
    .join("\n")
    .trim();
}

function parseAiAnalysisResults(responseText) {
  try {
    const jsonText = responseText
      .replace(/```json/gi, "")
      .replace(/```/g, "")
      .trim();
    const arrayStartIndex = jsonText.indexOf("[");
    const arrayEndIndex = jsonText.lastIndexOf("]");
    const safeJsonText = arrayStartIndex >= 0 && arrayEndIndex >= 0
      ? jsonText.slice(arrayStartIndex, arrayEndIndex + 1)
      : jsonText;
    const parsed = JSON.parse(safeJsonText);

    if (!Array.isArray(parsed)) {
      throw new Error("배열 형식이 아닙니다.");
    }

    return parsed.map((item, index) => normalizeAnalysisItem(item, index));
  } catch (error) {
    throw new Error("AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.");
  }
}

function normalizeAnalysisItem(item, index) {
  const severity = String(item.severity || "LOW").toUpperCase();
  const category = String(item.category || "SYSTEM").toUpperCase();

  return {
    id: index + 1,
    severity: severityWeights[severity] ? severity : "LOW",
    category,
    categoryLabel: item.categoryLabel || getCategoryLabel(category),
    errorCode: item.errorCode || "UNKNOWN",
    summary: item.summary || "AI 분석 요약 없음",
    affectedCount: Number(item.affectedCount) || 1,
    action: item.action || "상세 로그를 확인하세요.",
    rawText: item.rawText || ""
  };
}

function getCategoryLabel(category) {
  const rule = classificationRules.find((item) => item.category === category);
  return rule ? rule.categoryLabel : "기타";
}

function prepareAnalysisResults(results) {
  return [...results]
    .sort((a, b) => {
      const severityDiff = (severityOrder[a.severity] ?? 99) - (severityOrder[b.severity] ?? 99);
      return severityDiff || a.id - b.id;
    })
    .map((item, index) => ({
      ...item,
      id: index + 1
    }));
}

function analyzeLogByKeywords(inputText) {
  const lines = inputText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  return Object.entries(errorCodeIndex)
    .map(([errorCode, detail]) => {
      const matchedLines = lines.filter((line) => line.toUpperCase().includes(errorCode));

      if (matchedLines.length === 0) {
        return null;
      }

      return {
        id: 0,
        severity: detail.severity,
        category: detail.category,
        categoryLabel: detail.categoryLabel,
        errorCode: detail.errorCode,
        summary: detail.summary,
        affectedCount: matchedLines.length,
        action: detail.action,
        rawText: matchedLines.slice(0, 2).join("\n").slice(0, 180)
      };
    })
    .filter(Boolean)
    .map((item, index) => ({
      ...item,
      id: index + 1
    }));
}

function updateSummaryCards(results) {
  const totalAnalysisCount = results.length;
  const criticalAnalysisCount = getAnalysisCountBySeverity(results, "CRITICAL");
  const highAnalysisCount = getAnalysisCountBySeverity(results, "HIGH");
  const riskScoreValue = calculateRiskScore(results);

  totalCount.textContent = totalAnalysisCount;
  criticalCount.textContent = criticalAnalysisCount;
  highCount.textContent = highAnalysisCount;
  riskScore.textContent = riskScoreValue;
  riskStatus.textContent = getRiskStatusText(riskScoreValue);
}

function getAnalysisCountBySeverity(results, severity) {
  return results.filter((item) => item.severity === severity).length;
}

function calculateRiskScore(results) {
  const score = results.reduce((sum, item) => {
    return sum + severityWeights[item.severity];
  }, 0);

  return Math.min(100, score);
}

function getRiskStatusText(score) {
  if (score >= 80) {
    return "위험";
  }

  if (score >= 50) {
    return "경고";
  }

  if (score >= 20) {
    return "주의";
  }

  return "정상";
}

function renderTable(results) {
  if (results.length === 0) {
    resultTableBody.innerHTML = `
      <tr class="empty-row">
        <td colspan="6">분석 결과가 없습니다.</td>
      </tr>
    `;
    return;
  }

  resultTableBody.innerHTML = results
    .map((item) => {
      const severityClass = item.severity.toLowerCase();

      return `
        <tr>
          <td>${item.id}</td>
          <td><span class="badge ${severityClass}">${item.severity}</span></td>
          <td>${item.category}<br><span class="table-subtext">${item.categoryLabel}</span></td>
          <td>${item.errorCode}</td>
          <td>${item.summary}<br><span class="table-subtext">원문 매칭 수: ${item.affectedCount}</span></td>
          <td>${item.action}</td>
        </tr>
      `;
    })
    .join("");
}

function renderCharts(results) {
  destroyCharts();

  if (results.length === 0 || typeof Chart === "undefined") {
    return;
  }

  renderSeverityChart(results);
  renderCategoryChart(results);
}

function destroyCharts() {
  if (severityChart) {
    severityChart.destroy();
    severityChart = null;
  }

  if (categoryChart) {
    categoryChart.destroy();
    categoryChart = null;
  }
}

function renderSeverityChart(results) {
  const labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const data = labels.map((severity) => getAnalysisCountBySeverity(results, severity));

  severityChart = new Chart(severityChartCanvas, {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        {
          data,
          backgroundColor: labels.map((severity) => severityColors[severity]),
          borderColor: "#101724",
          borderWidth: 2
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: chartTextColor,
            boxWidth: 12,
            padding: 12,
            font: {
              size: 11
            }
          }
        }
      },
      cutout: "62%"
    }
  });
}

function renderCategoryChart(results) {
  const categoryMap = results.reduce((map, item) => {
    const label = `${item.category} (${item.categoryLabel})`;
    map[label] = (map[label] || 0) + 1;
    return map;
  }, {});
  const labels = Object.keys(categoryMap);
  const data = Object.values(categoryMap);
  const barThickness = Math.max(10, Math.min(18, Math.floor(140 / Math.max(labels.length, 1))));

  categoryChart = new Chart(categoryChartCanvas, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "분석 건수",
          data,
          backgroundColor: "rgba(43, 212, 255, 0.72)",
          borderColor: "#2bd4ff",
          borderWidth: 1,
          borderRadius: 6,
          barThickness
        }
      ]
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: chartTextColor,
            font: {
              size: 11
            }
          }
        }
      },
      scales: {
        x: {
          beginAtZero: true,
          ticks: {
            color: chartTextColor,
            precision: 0,
            font: {
              size: 11
            }
          },
          grid: {
            color: chartGridColor
          }
        },
        y: {
          ticks: {
            color: chartTextColor,
            font: {
              size: labels.length > 5 ? 10 : 11
            }
          },
          grid: {
            color: "rgba(151, 168, 194, 0.08)"
          }
        }
      }
    }
  });
}

function resetDashboard() {
  rawInput.value = "";
  totalCount.textContent = "0";
  criticalCount.textContent = "0";
  highCount.textContent = "0";
  riskScore.textContent = "0";
  riskStatus.textContent = "정상";
  statusPanel.textContent = "대기 중";
  latestAnalysisResults = [];
  resultTableBody.innerHTML = `
    <tr class="empty-row">
      <td colspan="6">분석 결과가 없습니다.</td>
    </tr>
  `;
  destroyCharts();
  analysisNotice.textContent = "로컬 샘플 분석은 API를 사용하지 않는 데모 분석입니다.";
}

function saveApiKey() {
  const apiKey = apiKeyInput.value.trim();

  if (!apiKey) {
    alert("저장할 OpenAI API Key를 입력하세요.");
    apiKeyInput.focus();
    return;
  }

  localStorage.setItem(API_KEY_STORAGE_NAME, apiKey);
  apiKeyInput.value = "";
  updateApiKeyStatus();
  analysisNotice.textContent = "API Key가 LocalStorage에 저장되었습니다. 운영 서비스에서는 서버에서 Key를 관리해야 합니다.";
}

function deleteApiKey() {
  localStorage.removeItem(API_KEY_STORAGE_NAME);
  apiKeyInput.value = "";
  updateApiKeyStatus();
  analysisNotice.textContent = "저장된 API Key를 삭제했습니다.";
}

function updateApiKeyStatus() {
  const hasApiKey = Boolean(localStorage.getItem(API_KEY_STORAGE_NAME));
  apiKeyStatus.textContent = hasApiKey ? "API Key 저장됨" : "API Key 미저장";
}

async function copyAnalysisJson() {
  if (latestAnalysisResults.length === 0) {
    alert("분석 결과가 없습니다.");
    return;
  }

  const jsonText = JSON.stringify(latestAnalysisResults, null, 2);

  try {
    await navigator.clipboard.writeText(jsonText);
    analysisNotice.textContent = "분석 결과 JSON을 클립보드에 복사했습니다.";
  } catch (error) {
    const copied = copyTextWithFallback(jsonText);

    if (copied) {
      analysisNotice.textContent = "분석 결과 JSON을 클립보드에 복사했습니다.";
      return;
    }

    analysisNotice.textContent = "브라우저 권한 문제로 JSON 복사에 실패했습니다.";
    alert("브라우저 권한 문제로 JSON 복사에 실패했습니다.");
  }
}

function copyTextWithFallback(text) {
  const tempTextarea = document.createElement("textarea");
  tempTextarea.value = text;
  tempTextarea.setAttribute("readonly", "");
  tempTextarea.style.position = "fixed";
  tempTextarea.style.left = "-9999px";
  document.body.appendChild(tempTextarea);
  tempTextarea.select();

  try {
    return document.execCommand("copy");
  } catch (error) {
    return false;
  } finally {
    document.body.removeChild(tempTextarea);
  }
}

loadSampleButton.addEventListener("click", loadSampleData);
analyzeButton.addEventListener("click", runMockAnalysis);
aiAnalyzeButton.addEventListener("click", runAiAnalysis);
resetButton.addEventListener("click", resetDashboard);
saveApiKeyButton.addEventListener("click", saveApiKey);
deleteApiKeyButton.addEventListener("click", deleteApiKey);
copyJsonButton.addEventListener("click", copyAnalysisJson);

updateApiKeyStatus();

if ("ResizeObserver" in window) {
  let previousInputHeight = rawInput.offsetHeight;

  new ResizeObserver(() => {
    const currentInputHeight = rawInput.offsetHeight;

    if (currentInputHeight > previousInputHeight) {
      window.scrollTo({
        top: document.documentElement.scrollHeight,
        behavior: "smooth"
      });
    }

    previousInputHeight = currentInputHeight;
  }).observe(rawInput);
}
