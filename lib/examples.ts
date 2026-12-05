export type Analysis = {
  level: "high" | "caution" | "unclear";
  title: string; summary: string; immediateAction: string;
  evidence: { quote: string; tactic: string; explanation: string }[];
  steps: string[]; question: string; uncertainty: string; extractedText: string;
  timeline: { quote: string; label: string }[];
};
export const examples: { name: string; category: string; text: string; analysis: Analysis }[] = [
  {
    name: "The urgent bank message", category: "Banking",
    text: "Dear customer, your account will be blocked in 30 minutes. Update your KYC now. Send your OTP to our verification officer to avoid suspension.",
    analysis: {
      level: "high", title: "Pause before sharing anything",
      summary: "This message combines an account-blocking threat with a request to hand over an OTP.",
      immediateAction: "Do not share the OTP. Check the request through your banking app or a contact you already trust.",
      evidence: [
        { quote: "blocked in 30 minutes", tactic: "Pressure to act", explanation: "A short deadline discourages you from checking the story." },
        { quote: "Send your OTP", tactic: "Sensitive information request", explanation: "Sharing a one-time password can allow someone else to authorize an action." }
      ],
      steps: ["Stop replying to this message.", "Open your banking app independently to check for notices.", "If you already shared an OTP, contact your bank promptly using its official channel."],
      question: "Did you initiate a request with your bank before receiving this message?",
      uncertainty: "This example illustrates warning signs. It does not authenticate the sender or inspect a bank account.", extractedText: "", timeline: []
    }
  },
  {
    name: "A family emergency", category: "Family",
    text: "Mum, it's me. My phone broke. Please send ₹15,000 to this new account right now. Don't call me or tell anyone, I'll explain later.",
    analysis: {
      level: "high", title: "Check who is really asking",
      summary: "An urgent request for money is paired with instructions not to call or tell anyone.",
      immediateAction: "Pause the payment and contact your family member through a number you already know.",
      evidence: [
        { quote: "this new account right now", tactic: "Urgent payment", explanation: "The sender wants money sent quickly to unfamiliar payment details." },
        { quote: "Don't call me or tell anyone", tactic: "Isolation", explanation: "This discourages independent verification and getting support." }
      ],
      steps: ["Do not use the new contact details to verify this request.", "Contact your family member or another trusted person independently.", "Wait until you can confirm the situation before taking action."],
      question: "Have you reached your family member through their usual number?",
      uncertainty: "A message alone cannot establish identity. PauseFirst does not detect voice cloning.", extractedText: "", timeline: []
    }
  },
  {
    name: "The job registration fee", category: "Jobs",
    text: "Congratulations! You are selected for the role without an interview. Pay a refundable registration fee of ₹2,500 within 20 minutes to reserve your position.",
    analysis: {
      level: "high", title: "Verify the offer before paying",
      summary: "This offer requests an upfront fee and pressures you to pay immediately.",
      immediateAction: "Pause the payment. Verify the role with the employer through independently found official channels.",
      evidence: [
        { quote: "refundable registration fee of ₹2,500", tactic: "Upfront payment", explanation: "An employment offer that asks you to pay to secure a role deserves careful scrutiny." },
        { quote: "within 20 minutes", tactic: "Artificial urgency", explanation: "The deadline gives you little time to independently verify the offer." }
      ],
      steps: ["Keep a copy of the message.", "Find the employer's official careers page independently.", "Contact the employer using its published details to verify the role."],
      question: "Did you apply for this role through the company's official careers page?",
      uncertainty: "This example does not verify a company's registration or the sender's identity.", extractedText: "", timeline: []
    }
  },
  {
    name: "An ordinary reminder", category: "Everyday",
    text: "Hi Priya, a reminder that our project meeting is tomorrow at 10 am in the usual room. Please bring your notes. Thanks, Anil.",
    analysis: {
      level: "unclear", title: "No obvious warning signs here",
      summary: "This sample is a routine reminder with no request for payment, credentials, or secrecy.",
      immediateAction: "If the message is unexpected, confirm with the person through your usual contact.",
      evidence: [], steps: ["Check whether you recognize the meeting and sender.", "If later messages request money or sensitive details, check those separately."],
      question: "", uncertainty: "No obvious warning signs does not mean the sender is verified or that a message is guaranteed safe.", extractedText: "", timeline: []
    }
  }
];

