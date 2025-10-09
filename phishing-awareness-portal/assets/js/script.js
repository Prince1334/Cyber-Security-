
const quizData = [
    {
        question: "You receive an email from your bank asking you to click a link to verify your account details. What should you do?",
        a: "Click the link and enter your details immediately.",
        b: "Ignore the email and delete it.",
        c: "Go to your bank's website directly by typing the address in your browser to check for any alerts.",
        d: "Reply to the email with your account information.",
        correct: "c",
    },
    {
        question: "What does the 'S' in 'HTTPS' stand for?",
        a: "Secure",
        b: "Standard",
        c: "Safe",
        d: "System",
        correct: "a",
    },
    {
        question: "An email with a generic greeting like 'Dear Valued Customer' is often a sign of...",
        a: "A premium service.",
        b: "A potential phishing attempt.",
        c: "A personalized offer.",
        d: "An internal company memo.",
        correct: "b",
    },
    {
        question: "What is the best way to create a strong password?",
        a: "Use your pet's name followed by your birth year.",
        b: "Use a common word like 'password123'.",
        c: "Use a long combination of uppercase letters, lowercase letters, numbers, and symbols.",
        d: "Use the same password for all your accounts.",
        correct: "c",
    },
];

const quiz = document.getElementById('quiz');

if (quiz) {
    const answerEls = document.querySelectorAll('.answer');
    const questionEl = document.getElementById('question');
    const a_text = document.getElementById('a_text');
    const b_text = document.getElementById('b_text');
    const c_text = document.getElementById('c_text');
    const d_text = document.getElementById('d_text');
    const submitBtn = document.getElementById('submit');

    let currentQuiz = 0;
    let score = 0;

    loadQuiz();

    function loadQuiz() {
        deselectAnswers();
        const currentQuizData = quizData[currentQuiz];
        questionEl.innerText = currentQuizData.question;
        a_text.innerText = currentQuizData.a;
        b_text.innerText = currentQuizData.b;
        c_text.innerText = currentQuizData.c;
        d_text.innerText = currentQuizData.d;
    }

    function deselectAnswers() {
        answerEls.forEach(answerEl => answerEl.checked = false);
    }

    function getSelected() {
        let answer;
        answerEls.forEach(answerEl => {
            if (answerEl.checked) {
                answer = answerEl.id;
            }
        });
        return answer;
    }

    submitBtn.addEventListener('click', () => {
        const answer = getSelected();
        if (answer) {
            if (answer === quizData[currentQuiz].correct) {
                score++;
            }
            currentQuiz++;
            if (currentQuiz < quizData.length) {
                loadQuiz();
            } else {
                quiz.innerHTML = `
                    <h2>You answered ${score}/${quizData.length} questions correctly</h2>
                    <button class="btn" onclick="location.reload()">Reload Quiz</button>
                `;
            }
        }
    });
}
