import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'java-xxe-documentbuilder-01': {
    title: 'Java (DocumentBuilderFactory): Parsing a product feed XML with default settings',
    hints: [
      'What are the default security settings of DocumentBuilderFactory.newInstance()?',
      'By default, DOCTYPE and external entities (SYSTEM) are allowed.',
      'You must disable DTD: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).',
    ],
    explanation: {
      rootCause:
        'DocumentBuilderFactory.newInstance() allows DOCTYPE processing and external entity substitution by default.',
      exploitation:
        'Supplying <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]> allows reading local files or performing SSRF (and OOB XXE).',
      fixNotes:
        'Fully disable DTD via disallow-doctype-decl = true and turn off external entities and XInclude.',
      interviewChecklist: [
        'Point out the insecure defaults of DocumentBuilderFactory',
        'Name the feature disallow-doctype-decl = true',
      ],
    },
  },
  'java-xxe-saxparser-02': {
    title:
      'Java (SAXParserFactory): Streaming parse of a price list without disabling external entities',
    hints: [
      'Does setNamespaceAware(true) affect XXE protection?',
      'SAXParserFactory loads external entities and parameter DTDs by default.',
      'Even if the response is not returned to the client, Blind OOB XXE is possible.',
    ],
    explanation: {
      rootCause:
        'SAXParserFactory.newInstance() allows DTD and external entities by default; setNamespaceAware(true) has no effect on this.',
      exploitation:
        'Via parameter entities (%dtd;) and an external DTD, an attacker performs Blind Out-of-Band XXE, exfiltrating files to an external server.',
      fixNotes:
        'Set disallow-doctype-decl = true and disable external-general-entities and external-parameter-entities.',
      interviewChecklist: [
        'Understand that Blind OOB XXE works without the tag contents being returned in the response',
        'Disable DTD and external entities in SAXParserFactory',
      ],
    },
  },
  'java-xxe-schemafactory-03': {
    title: 'Java (SchemaFactory): XXE at the pre-validation XSD stage',
    hints: [
      'Many people protect only the main DOM/SAX parser, forgetting the XSD validation stage.',
      'javax.xml.validation.Validator uses its own XML parser.',
      'You need to clear XMLConstants.ACCESS_EXTERNAL_DTD and ACCESS_EXTERNAL_SCHEMA on both SchemaFactory and Validator.',
    ],
    explanation: {
      rootCause:
        'SchemaFactory and Validator allow access to external DTDs and XSD schemas by default when validating user-supplied XML.',
      exploitation:
        'An XXE payload fires at the validator.validate(...) stage, before the XML ever reaches the main (even if protected) parser.',
      fixNotes:
        'Explicitly set XMLConstants.ACCESS_EXTERNAL_DTD = "" and XMLConstants.ACCESS_EXTERNAL_SCHEMA = "" on SchemaFactory and Validator.',
      interviewChecklist: [
        'Remember that the XSD Validator is a separate XXE vector ahead of the main parser',
        'Clear ACCESS_EXTERNAL_DTD and ACCESS_EXTERNAL_SCHEMA',
      ],
    },
  },
  'java-xxe-transformerfactory-04': {
    title:
      'Java (TransformerFactory): Processing XML via XSLT with the default factory',
    hints: [
      'TransformerFactory.newInstance() also creates an XML parser with default settings.',
      'When transformer.transform(...) is called, the input xmlData is parsed with external entities allowed.',
      'You need to reset ACCESS_EXTERNAL_DTD and ACCESS_EXTERNAL_STYLESHEET to "" and enable FEATURE_SECURE_PROCESSING.',
    ],
    explanation: {
      rootCause:
        'The standard TransformerFactory parses the input XML with external entities allowed during transform() (and, when the XSLT is controllable, allows calling Java methods).',
      exploitation:
        'The contents of local files, via XXE in xmlData, are embedded directly into the generated HTML report.',
      fixNotes:
        'Set ACCESS_EXTERNAL_DTD = "", ACCESS_EXTERNAL_STYLESHEET = "" and enable FEATURE_SECURE_PROCESSING.',
      interviewChecklist: [
        'Know that TransformerFactory (XSLT) is also vulnerable to XXE',
        'Set ACCESS_EXTERNAL_DTD/STYLESHEET to "" + FEATURE_SECURE_PROCESSING',
      ],
    },
  },
  'java-xxe-stax-xmlinputfactory-05': {
    title:
      'Java (XMLInputFactory / StAX): Incomplete protection when only IS_SUPPORTING_EXTERNAL_ENTITIES is disabled',
    hints: [
      'The developer has already disabled IS_SUPPORTING_EXTERNAL_ENTITIES. Why is that not enough in StAX?',
      'The XMLInputFactory.SUPPORT_DTD property is still enabled by default!',
      'The parser keeps loading external DTDs (OOB XXE) and is exposed to Billion Laughs (DoS).',
    ],
    explanation: {
      rootCause:
        'Disabling only IS_SUPPORTING_EXTERNAL_ENTITIES leaves XMLInputFactory.SUPPORT_DTD active, allowing external DTDs to be loaded and local entities to be expanded (Billion Laughs).',
      exploitation:
        'An attacker loads an external DTD for OOB XXE or sends an XML bomb (Billion Laughs) for denial of service.',
      fixNotes:
        'When configuring StAX (XMLInputFactory), always disable both properties: SUPPORT_DTD and IS_SUPPORTING_EXTERNAL_ENTITIES.',
      interviewChecklist: [
        'Notice the incomplete StAX configuration (no SUPPORT_DTD = false)',
        'Mention OOB XXE and Billion Laughs DoS',
      ],
    },
  },
  'php-xxe-domdocument-noent-06': {
    title: 'PHP (DOMDocument): The LIBXML_NOENT flag trap',
    hints: [
      'The name of the LIBXML_NOENT flag sounds like "No Entities". What does it actually do?',
      'In libxml2, LIBXML_NOENT means "substitute entity values instead of reference nodes" (XML_PARSE_NOENT)!',
      'Even in PHP 8+, passing LIBXML_NOENT forcibly enables external entity resolution.',
    ],
    explanation: {
      rootCause:
        'The LIBXML_NOENT constant in libxml2 means "expand and substitute entities" (Substitute Entities), not to forbid them. In PHP 8+ it forcibly enables XXE.',
      exploitation:
        'Passing XML with <!ENTITY xxe SYSTEM "file:///etc/passwd"> inside <title>&xxe;</title> returns the file contents in the $titles array.',
      fixNotes:
        'Remove LIBXML_NOENT and use LIBXML_NONET (in PHP 8+ external entities are disabled by default unless you pass LIBXML_NOENT).',
      interviewChecklist: [
        'Know the classic LIBXML_NOENT trap ("substitute", not "forbid")',
        'Remove LIBXML_NOENT and use LIBXML_NONET',
      ],
    },
  },
  'php-xxe-simplexml-noent-dtdload-07': {
    title:
      'PHP (simplexml_load_string): Enabling LIBXML_NOENT | LIBXML_DTDLOAD while parsing a webhook',
    hints: [
      'Look at the third argument of simplexml_load_string().',
      'The combination LIBXML_NOENT | LIBXML_DTDLOAD forces libxml2 to load external DTDs and expand entities.',
      'Both local file reading via php://filter and Blind XXE are possible.',
    ],
    explanation: {
      rootCause:
        'The LIBXML_NOENT | LIBXML_DTDLOAD flags forcibly enable loading of external DTDs and substitution of general and parameter entities.',
      exploitation:
        'Reading local files via php://filter/convert.base64-encode/resource=... and Blind OOB XXE via an external DTD.',
      fixNotes:
        'Remove LIBXML_NOENT and LIBXML_DTDLOAD, leaving only LIBXML_NONET.',
      interviewChecklist: [
        'Find the dangerous LIBXML_NOENT | LIBXML_DTDLOAD flags',
        'Replace with LIBXML_NONET',
      ],
    },
  },
  'php-xxe-xmlreader-svg-08': {
    title:
      'PHP (XMLReader + SVG): Reading an uploaded SVG image with SUBST_ENTITIES',
    hints: [
      'SVG is an XML document. Does LIBXML_NONET protect against reading local files via file://?',
      'LIBXML_NONET blocks only the network, not file://.',
      'The XMLReader::SUBST_ENTITIES property = true enables substitution of external entities (analogous to LIBXML_NOENT).',
    ],
    explanation: {
      rootCause:
        'Enabling XMLReader::SUBST_ENTITIES = true activates substitution of external entities when parsing a user-supplied SVG file, and LIBXML_NONET does not block file://.',
      exploitation:
        'Uploading an SVG file with <!ENTITY xxe SYSTEM "file:///etc/passwd"> inside <title>&xxe;</title> discloses the contents of local files.',
      fixNotes:
        'Remove setParserProperty(XMLReader::SUBST_ENTITIES, true) and reject SVG files when an XMLReader::DOC_TYPE node is detected.',
      interviewChecklist: [
        'Understand that SVG is an XXE vector and LIBXML_NONET does not block file://',
        'Remove SUBST_ENTITIES = true and block XMLReader::DOC_TYPE',
      ],
    },
  },
  'php-xxe-dom-xinclude-09': {
    title:
      'PHP (DOMDocument::xinclude): Expanding XInclude directives in user-supplied XML',
    hints: [
      'There is no LIBXML_NOENT flag here, and not even a DTD is needed. What does the next line do?',
      '$dom->xinclude() processes elements in the XInclude namespace (2001/XInclude).',
      'The tag <xi:include href="file:///etc/passwd" parse="text"/> will embed the file directly into the document.',
    ],
    explanation: {
      rootCause:
        'Calling $dom->xinclude() on untrusted XML forces the parser to process XInclude directives and substitute the contents of local files.',
      exploitation:
        'Passing <root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></root> returns the file in saveXML().',
      fixNotes:
        'Never call xinclude() on XML documents that come from the user.',
      interviewChecklist: [
        'Recognize XInclude injection via $dom->xinclude()',
        'Remove the xinclude() call for untrusted input',
      ],
    },
  },
  'ts-xxe-libxmljs-noent-10': {
    title:
      'TypeScript (Node.js + libxmljs2): Parsing XML with the { noent: true } option',
    hints: [
      'libxmljs2 is a wrapper over the native C library libxml2.',
      'What does the { noent: true } option mean?',
      'noent: true enables substitution of external entities (XXE).',
    ],
    explanation: {
      rootCause:
        'libxmljs2 inherits libxml2 flags: the { noent: true } option activates substitution of external entities when parsing XML.',
      exploitation:
        'Passing XML with <!ENTITY xxe SYSTEM "file:///etc/passwd"> in the id attribute returns the file contents in the JSON response.',
      fixNotes:
        'Set noent: false (or remove the option) and make sure dtdload: false.',
      interviewChecklist: [
        'Know that { noent: true } in libxmljs2 enables XXE',
        'Set noent: false and dtdload: false',
      ],
    },
  },
  'ts-xxe-libxmljs-dtdload-11': {
    title:
      'TypeScript (Node.js + libxmljs2): Blind XXE when enabling dtdload: true',
    hints: [
      'noent: false is already set, but look at the second option.',
      'dtdload: true allows loading external DTDs over the network and expanding parameter entities (%xxe;).',
      'This opens the door to Blind Out-of-Band XXE even with noent: false.',
    ],
    explanation: {
      rootCause:
        'Although noent: false blocks substitution of general entities, dtdload: true allows loading external DTDs over the network and processing parameter entities (%xxe;).',
      exploitation:
        'An attacker loads an external DTD from their own server and exfiltrates local files via HTTP request parameters (Blind OOB XXE).',
      fixNotes:
        'Disable dtdload: false and dtdvalid: false when parsing untrusted XML.',
      interviewChecklist: [
        'Understand that dtdload: true with noent: false still yields Blind OOB XXE',
        'Set dtdload: false and dtdvalid: false',
      ],
    },
  },
  'python-xxe-lxml-resolve-12': {
    title:
      'Python (lxml.etree): Explicitly enabling entity resolution while parsing a SAML response',
    hints: [
      'Does no_network=True protect when resolve_entities=True is enabled?',
      'no_network=True blocks only network requests, not the file:// scheme!',
      'Use defusedxml or resolve_entities=False, no_network=True, dtd_validation=False.',
    ],
    explanation: {
      rootCause:
        'Explicitly enabled resolve_entities=True allows substitution of external entities; the no_network=True flag does not block reading local files via file://.',
      exploitation:
        'Passing a SAMLResponse with <!ENTITY xxe SYSTEM "file:///etc/passwd"> inside the Issuer tag returns the file contents in the JSON response.',
      fixNotes:
        'For untrusted XML in Python, use the defusedxml library or explicitly set resolve_entities=False, no_network=True, dtd_validation=False.',
      interviewChecklist: [
        'Show that no_network=True does not protect against file:// when resolve_entities=True',
        'Suggest defusedxml or resolve_entities=False',
      ],
    },
  },
  'python-safe-xxe-defusedxml-27': {
    title:
      'Python (defusedxml): Parsing an incoming XML product catalog',
    hints: [
      'Which library parses the XML in this code?',
      'defusedxml.ElementTree blocks DTD, external entities (XXE), and billion laughs expansion by default.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against XXE and the XML Bomb (Billion Laughs).',
      exploitation:
        'Trying to pass <!DOCTYPE> or <!ENTITY> causes the document to be rejected by the defusedxml library.',
      fixNotes:
        'Unlike lxml with resolve_entities=True, defusedxml blocks external entities and DTD at the parser level.',
      interviewChecklist: [
        'Confirm the use of defusedxml instead of lxml / the standard xml.etree',
        'Note the limit on the XML body size',
      ],
    },
  },
}
export default map