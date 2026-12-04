"""Privacy-preserving teen digital wellness check-in & helpline directory."""

from app.models import HelplineItem, LanguageCode, WellnessCheckRequest, WellnessCheckResponse

_HELPLINES: dict[LanguageCode, list[HelplineItem]] = {
    "bn": [
        HelplineItem(
            region="বাংলাদেশ",
            name="চাইল্ড হেল্পলাইন (১০৯৮)",
            contact="1098 (টোল-ফ্রি, ২৪/৭)",
            description="শিশু ও কিশোর-কিশোরীদের যেকোনো হয়রানি, ঝুঁকি বা মানসিক সহায়তার জন্য সরকারি হেল্পলাইন।",
        ),
        HelplineItem(
            region="বাংলাদেশ",
            name="জাতীয় জরুরি সেবা (৯৯৯)",
            contact="999 (২৪/৭)",
            description="গুরুতর সাইবার হুমকি, ব্ল্যাকমেইল বা তাৎক্ষণিক বিপদের ক্ষেত্রে পুলিশ ও জরুরি সহায়তা।",
        ),
        HelplineItem(
            region="বাংলাদেশ",
            name="নারী ও শিশু নির্যাতন প্রতিরোধ হেল্পলাইন",
            contact="109 (টোল-ফ্রি, ২৪/৭)",
            description="অনলাইন হয়রানি, সাইবার বুলিং বা নির্যাতন প্রতিরোধে পরামর্শ ও আইনি সহায়তা।",
        ),
        HelplineItem(
            region="Global",
            name="Take It Down (NCMEC)",
            contact="takeitdown.ncmec.org",
            description="১৮ বছরের কম বয়সীদের ব্যক্তিগত ছবি অনলাইনে ছড়ানো বন্ধে সহায়ক ফ্রি আন্তর্জাতিক টুল।",
        ),
    ],
    "en": [
        HelplineItem(
            region="Bangladesh",
            name="Child Helpline Bangladesh",
            contact="1098 (Toll-Free, 24/7)",
            description="Confidential support for children and teens facing online abuse, harassment, or distress.",
        ),
        HelplineItem(
            region="Bangladesh",
            name="National Emergency Service",
            contact="999 (24/7)",
            description="Immediate police and emergency assistance for severe threats or extortion.",
        ),
        HelplineItem(
            region="Global / US & Canada",
            name="Crisis Text Line",
            contact="Text HOME to 741741",
            description="Free, 24/7 confidential crisis support via text message.",
        ),
        HelplineItem(
            region="Global",
            name="Take It Down (NCMEC)",
            contact="takeitdown.ncmec.org",
            description="Free service to help remove or stop the online sharing of private teen images.",
        ),
    ],
}


def build_wellness_support(req: WellnessCheckRequest) -> WellnessCheckResponse:
    """Return empathetic grounding guidance without storing any personal check-in data."""
    if req.language == "bn":
        affirmations = {
            "anxious": "আপনি এখন যে অস্বস্তি বা দুশ্চিন্তা অনুভব করছেন তা স্বাভাবিক। আপনি একা নন, এবং এই পরিস্থিতি সামলানোর উপায় আছে।",
            "upset": "খারাপ বা আঘাতজনক কিছু দেখলে মন খারাপ হওয়া স্বাভাবিক। আপনার অনুভূতি গুরুত্বপূর্ণ, এবং এটি কখনোই আপনার দোষ নয়।",
            "pressured": "কারো অনলাইন চাপে পড়ে এখনই কোনো সিদ্ধান্ত নেওয়ার দরকার নেই। আপনার নিরাপত্তা ও সীমা সবার আগে।",
            "confused": "সন্দেহ হওয়া মানেই আপনি সচেতনভাবে ভাবছেন। ধীরে ধীরে যাচাই করে নিরাপদ পদক্ষেপ নেওয়াই বুদ্ধিমানের কাজ।",
            "okay": "আপনি শান্ত থাকতে পারছেন জেনে ভালো লাগল। তবুও নিরাপত্তা নিশ্চিত করতে প্রাইভেসি ও ব্লক সেটিংস চেক করে নিন।",
        }
        grounding = [
            "৪ সেকেন্ড ধরে নাক দিয়ে ধীরে শ্বাস নিন, ৪ সেকেন্ড ধরে রাখুন, এবং ৬ সেকেন্ড ধরে মুখ দিয়ে ছাড়ুন (৩ বার)।",
            "স্ক্রিন থেকে চোখ সরিয়ে আপনার আশপাশের ৫টি জিনিস দেখুন এবং নিজেকে মনে করিয়ে দিন আপনি এখন নিরাপদ জায়গায় আছেন।",
            "এখনই কোনো মেসেজের উত্তর দেবেন না—সিদ্ধান্ত নেওয়ার আগে অন্তত ১০ মিনিট বিরতি নিন।",
        ]
        incident_steps = {
            "cyberbullying": [
                "আক্রমণকারীর প্রোফাইল ও মেসেজের স্ক্রিনশট সেভ করুন।",
                "অ্যাকাউন্টটি ব্লক ও রিপোর্ট করুন এবং মেসেজ রিকোয়েস্ট সীমিত করুন।",
                "মা-বাবা, শিক্ষক বা বিশ্বস্ত বড় কারো সাথে কথা বলুন।",
            ],
            "scam_phishing": [
                "পাসওয়ার্ড পরিবর্তন করুন এবং Two-Factor Authentication (2FA) চালু করুন।",
                "সন্দেহজনক লিংকে ঢুকলে ব্রাউজার সেশন লগআউট করুন।",
            ],
            "coercion_grooming": [
                "কথা বলা সম্পূর্ণ বন্ধ করুন; কখনোই ছবি বা টাকা পাঠাবেন না।",
                "সব প্রমাণ সেভ করে এখনই মা-বাবা বা ১০৯৮ হেল্পলাইনে যোগাযোগ করুন।",
            ],
            "impersonation": [
                "ভুয়া অ্যাকাউন্টটি প্ল্যাটফর্মে 'Impersonation' হিসেবে রিপোর্ট করুন।",
                "বন্ধুদের সতর্ক করুন যেন ওই ভুয়া অ্যাকাউন্ট থেকে আসা কোনো লিংকে ক্লিক না করে।",
            ],
            "other": [
                "স্ক্রিনশট সংরক্ষণ করুন এবং অ্যাকাউন্ট প্রাইভেসি সেটিংস চেক করুন।",
                "বিশ্বস্ত কোনো বড় মানুষের পরামর্শ নিন।",
            ],
        }
        return WellnessCheckResponse(
            affirmation=affirmations[req.feeling],
            grounding_steps=grounding,
            next_steps=incident_steps[req.incident_type],
            helplines=_HELPLINES["bn"],
        )

    affirmations = {
        "anxious": "Feeling anxious after a stressful online moment is completely normal. Take a breath—you are not alone, and we can take this one step at a time.",
        "upset": "It is okay to feel hurt or upset. What happened is not your fault, and your safety matters most.",
        "pressured": "You never owe anyone an instant reply, photo, or favor online. Slowing down takes away their pressure.",
        "confused": "Questioning suspicious messages shows strong digital awareness. Checking before reacting keeps you safe.",
        "okay": "Glad you are feeling steady. Taking proactive steps now will keep your account and peace of mind protected.",
    }
    grounding = [
        "Breathe in slowly for 4 seconds, hold for 4 seconds, and exhale for 6 seconds (repeat 3 times).",
        "Put your phone down for 5 minutes and notice 5 calm things around your room.",
        "Remind yourself: you do not have to reply right now.",
    ]
    incident_steps = {
        "cyberbullying": [
            "Screenshot the message and sender profile for evidence.",
            "Block and report the account, and restrict DMs to friends only.",
            "Talk with a parent, school counselor, or trusted adult.",
        ],
        "scam_phishing": [
            "Update your password and turn on Two-Factor Authentication (2FA).",
            "Sign out of unknown sessions in your account security settings.",
        ],
        "coercion_grooming": [
            "Stop replying immediately—never comply with threats or secrecy demands.",
            "Save screenshots and reach out to a trusted adult or a helpline right away.",
        ],
        "impersonation": [
            "Report the fake profile for impersonation on the platform.",
            "Warn close friends not to accept requests or links from the fake account.",
        ],
        "other": [
            "Save evidence and review your privacy settings.",
            "Check in with a trusted adult if you still feel uneasy.",
        ],
    }
    return WellnessCheckResponse(
        affirmation=affirmations[req.feeling],
        grounding_steps=grounding,
        next_steps=incident_steps[req.incident_type],
        helplines=_HELPLINES["en"],
    )
