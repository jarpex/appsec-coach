import type { Snippet } from '../types/domain'

export const XXE_SNIPPETS: Snippet[] = [
  {
    id: 'java-xxe-documentbuilder-01',
    title: 'Java (DocumentBuilderFactory): Парсинг XML-фида товаров с настройками по умолчанию',
    language: 'java',
    category: 'xxe',
    difficulty: 'junior',
    tags: ['java', 'xxe', 'dom'],
    isVulnerable: true,
    vulnerableLines: [13, 14],
    code: `package com.marketplace.catalog;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

public class CatalogFeedParser {

    public int countOffers(String xmlPayload) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();

        ByteArrayInputStream input = new ByteArrayInputStream(xmlPayload.getBytes(StandardCharsets.UTF_8));
        Document doc = builder.parse(input);

        NodeList offers = doc.getElementsByTagName("offer");
        return offers.getLength();
    }
}`,
    hints: [
      'Какие настройки безопасности по умолчанию у DocumentBuilderFactory.newInstance()?',
      'По умолчанию разрешены DOCTYPE и внешние сущности (SYSTEM).',
      'Необходимо запретить DTD: factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true).',
    ],
    explanation: {
      rootCause:
        'DocumentBuilderFactory.newInstance() по умолчанию разрешает обработку DOCTYPE и подстановку внешних сущностей.',
      exploitation:
        'Передача <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]> позволяет читать локальные файлы или проводить SSRF (и OOB XXE).',
      fixCode: `DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);`,
      fixNotes:
        'Полностью запретите DTD через disallow-doctype-decl = true и отключите внешние сущности и XInclude.',
      interviewChecklist: [
        'Отметить небезопасные дефолты DocumentBuilderFactory',
        'Назвать feature disallow-doctype-decl = true',
      ],
    },
  },
  {
    id: 'java-xxe-saxparser-02',
    title: 'Java (SAXParserFactory): Потоковый разбор прайс-листа без отключения внешних сущностей',
    language: 'java',
    category: 'xxe',
    difficulty: 'junior',
    tags: ['java', 'xxe', 'sax'],
    isVulnerable: true,
    vulnerableLines: [12, 15],
    code: `package com.marketplace.pricing;

import java.io.InputStream;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import org.xml.sax.Attributes;
import org.xml.sax.helpers.DefaultHandler;

public class PriceUpdateSaxService {

    public void processStream(InputStream xmlStream) throws Exception {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.setNamespaceAware(true);

        SAXParser saxParser = factory.newSAXParser();
        saxParser.parse(xmlStream, new DefaultHandler() {
            @Override
            public void startElement(String uri, String localName, String qName, Attributes attributes) {
                if ("price".equals(qName)) {
                    String currency = attributes.getValue("currency");
                    System.out.println("Processing price in " + currency);
                }
            }
        });
    }
}`,
    hints: [
      'Влияет ли setNamespaceAware(true) на защиту от XXE?',
      'SAXParserFactory по умолчанию загружает внешние сущности и параметрические DTD.',
      'Даже если ответ не возвращается клиенту, возможен Blind OOB XXE.',
    ],
    explanation: {
      rootCause:
        'SAXParserFactory.newInstance() разрешает DTD и внешние сущности по умолчанию; setNamespaceAware(true) на это не влияет.',
      exploitation:
        'Через параметрические сущности (%dtd;) и внешний DTD злоумышленник проводит Blind Out-of-Band XXE, эксфильтруя файлы на внешний сервер.',
      fixCode: `SAXParserFactory factory = SAXParserFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);`,
      fixNotes:
        'Задайте disallow-doctype-decl = true и отключите external-general-entities и external-parameter-entities.',
      interviewChecklist: [
        'Понимать, что Blind OOB XXE работает без вывода содержимого тегов в ответ',
        'Отключить DTD и внешние сущности в SAXParserFactory',
      ],
    },
  },
  {
    id: 'java-xxe-schemafactory-03',
    title: 'Java (SchemaFactory): XXE на этапе предварительной XSD-валидации',
    language: 'java',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['java', 'xxe', 'xsd', 'validator'],
    isVulnerable: true,
    vulnerableLines: [15, 20, 21],
    code: `package com.marketplace.billing;

import java.io.StringReader;
import javax.xml.XMLConstants;
import javax.xml.transform.stream.StreamSource;
import javax.xml.validation.Schema;
import javax.xml.validation.SchemaFactory;
import javax.xml.validation.Validator;

public class InvoiceXsdValidator {

    private final Schema invoiceSchema;

    public InvoiceXsdValidator(StreamSource xsdSource) throws Exception {
        SchemaFactory schemaFactory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
        this.invoiceSchema = schemaFactory.newSchema(xsdSource);
    }

    public void validate(String rawInvoiceXml) throws Exception {
        Validator validator = invoiceSchema.newValidator();
        validator.validate(new StreamSource(new StringReader(rawInvoiceXml)));
    }
}`,
    hints: [
      'Многие защищают только основной DOM/SAX парсер, забывая про этап XSD-валидации.',
      'javax.xml.validation.Validator использует собственный XML-парсер.',
      'У SchemaFactory и Validator нужно очистить XMLConstants.ACCESS_EXTERNAL_DTD и ACCESS_EXTERNAL_SCHEMA.',
    ],
    explanation: {
      rootCause:
        'SchemaFactory и Validator по умолчанию разрешают обращение к внешним DTD и XSD-схемам при валидации пользовательского XML.',
      exploitation:
        'XXE-пейлоад срабатывает на этапе validator.validate(...) ещё до попадания XML в основной (даже защищённый) парсер.',
      fixCode: `SchemaFactory schemaFactory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
schemaFactory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
schemaFactory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
// и у validator:
validator.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
validator.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");`,
      fixNotes:
        'Явно установите XMLConstants.ACCESS_EXTERNAL_DTD = "" и XMLConstants.ACCESS_EXTERNAL_SCHEMA = "" на SchemaFactory и Validator.',
      interviewChecklist: [
        'Помнить, что XSD Validator — отдельный вектор XXE до основного парсера',
        'Очистить ACCESS_EXTERNAL_DTD и ACCESS_EXTERNAL_SCHEMA',
      ],
    },
  },
  {
    id: 'java-xxe-transformerfactory-04',
    title: 'Java (TransformerFactory): Обработка XML через XSLT с дефолтной фабрикой',
    language: 'java',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['java', 'xxe', 'xslt', 'transformerfactory'],
    isVulnerable: true,
    vulnerableLines: [13, 17],
    code: `package com.marketplace.reports;

import java.io.StringReader;
import java.io.StringWriter;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;

public class OrderReportRenderer {

    public String renderHtml(String xmlData, StreamSource xsltTemplate) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        Transformer transformer = tf.newTransformer(xsltTemplate);

        StringWriter out = new StringWriter();
        transformer.transform(new StreamSource(new StringReader(xmlData)), new StreamResult(out));
        return out.toString();
    }
}`,
    hints: [
      'TransformerFactory.newInstance() также создаёт XML-парсер с настройками по умолчанию.',
      'При вызове transformer.transform(...) входной xmlData разбирается с разрешёнными внешними сущностями.',
      'Нужно сбросить ACCESS_EXTERNAL_DTD и ACCESS_EXTERNAL_STYLESHEET в "" и включить FEATURE_SECURE_PROCESSING.',
    ],
    explanation: {
      rootCause:
        'Стандартная TransformerFactory при transform() разбирает входной XML с разрешёнными внешними сущностями (а при контроле над XSLT позволяет вызывать Java-методы).',
      exploitation:
        'Содержимое локальных файлов через XXE в xmlData встраивается прямо в сгенерированный HTML-отчёт.',
      fixCode: `TransformerFactory tf = TransformerFactory.newInstance();
tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");`,
      fixNotes:
        'Установите ACCESS_EXTERNAL_DTD = "", ACCESS_EXTERNAL_STYLESHEET = "" и включите FEATURE_SECURE_PROCESSING.',
      interviewChecklist: [
        'Знать, что TransformerFactory (XSLT) тоже уязвима к XXE',
        'Установить ACCESS_EXTERNAL_DTD/STYLESHEET в "" + FEATURE_SECURE_PROCESSING',
      ],
    },
  },
  {
    id: 'java-xxe-stax-xmlinputfactory-05',
    title: 'Java (XMLInputFactory / StAX): Неполная защита при отключении только IS_SUPPORTING_EXTERNAL_ENTITIES',
    language: 'java',
    category: 'xxe',
    difficulty: 'senior',
    tags: ['java', 'xxe', 'stax', 'xmlinputfactory'],
    isVulnerable: true,
    vulnerableLines: [11, 12],
    code: `package com.marketplace.logistics;

import java.io.InputStream;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamReader;

public class ShipmentXmlReader {

    public String extractTrackingCode(InputStream body) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);

        XMLStreamReader reader = factory.createXMLStreamReader(body);
        while (reader.hasNext()) {
            if (reader.next() == XMLStreamConstants.START_ELEMENT && "tracking".equals(reader.getLocalName())) {
                return reader.getElementText();
            }
        }
        return null;
    }
}`,
    hints: [
      'Разработчик уже отключил IS_SUPPORTING_EXTERNAL_ENTITIES. Почему этого мало в StAX?',
      'Свойство XMLInputFactory.SUPPORT_DTD всё ещё включено по умолчанию!',
      'Парсер продолжает загружать внешние DTD (OOB XXE) и подвержен Billion Laughs (DoS).',
    ],
    explanation: {
      rootCause:
        'Отключение только IS_SUPPORTING_EXTERNAL_ENTITIES оставляет активным XMLInputFactory.SUPPORT_DTD, позволяя загружать внешние DTD и разворачивать локальные сущности (Billion Laughs).',
      exploitation:
        'Атакующий загружает внешний DTD для OOB XXE или отправляет XML-бомбу (Billion Laughs) для отказа в обслуживании.',
      fixCode: `XMLInputFactory factory = XMLInputFactory.newInstance();
factory.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);`,
      fixNotes:
        'При настройке StAX (XMLInputFactory) обязательно отключайте оба свойства: и SUPPORT_DTD, и IS_SUPPORTING_EXTERNAL_ENTITIES.',
      interviewChecklist: [
        'Заметить неполную конфигурацию StAX (нет SUPPORT_DTD = false)',
        'Упомянуть OOB XXE и Billion Laughs DoS',
      ],
    },
  },
  {
    id: 'php-xxe-domdocument-noent-06',
    title: 'PHP (DOMDocument): Ловушка с флагом LIBXML_NOENT',
    language: 'php',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['php', 'xxe', 'domdocument', 'libxml_noent'],
    isVulnerable: true,
    vulnerableLines: [8],
    code: `<?php

declare(strict_types=1);

function parseSellerFeed(string $xmlContent): array
{
    $dom = new DOMDocument();
    $dom->loadXML($xmlContent, LIBXML_NOENT);

    $titles = [];
    foreach ($dom->getElementsByTagName('title') as $node) {
        $titles[] = $node->textContent;
    }

    return $titles;
}`,
    hints: [
      'Название флага LIBXML_NOENT звучит как "No Entities". Что он делает на самом деле?',
      'В libxml2 LIBXML_NOENT означает "подставить значения сущностей вместо узлов-ссылок" (XML_PARSE_NOENT)!',
      'Даже в PHP 8+ передача LIBXML_NOENT принудительно включает разрешение внешних сущностей.',
    ],
    explanation: {
      rootCause:
        'Константа LIBXML_NOENT в libxml2 означает "раскрывать и подставлять сущности" (Substitute Entities), а не запрещать их. В PHP 8+ она принудительно включает XXE.',
      exploitation:
        'Передача XML с <!ENTITY xxe SYSTEM "file:///etc/passwd"> внутри <title>&xxe;</title> возвращает содержимое файла в массиве $titles.',
      fixCode: `$dom->loadXML($xmlContent, LIBXML_NONET);`,
      fixNotes:
        'Уберите LIBXML_NOENT и используйте LIBXML_NONET (в PHP 8+ внешние сущности отключены по умолчанию, если не передавать LIBXML_NOENT).',
      interviewChecklist: [
        'Знать классическую ловушку LIBXML_NOENT ("подставить", а не "запретить")',
        'Убрать LIBXML_NOENT и использовать LIBXML_NONET',
      ],
    },
  },
  {
    id: 'php-xxe-simplexml-noent-dtdload-07',
    title: 'PHP (simplexml_load_string): Включение LIBXML_NOENT | LIBXML_DTDLOAD при разборе вебхука',
    language: 'php',
    category: 'xxe',
    difficulty: 'junior',
    tags: ['php', 'xxe', 'simplexml'],
    isVulnerable: true,
    vulnerableLines: [10],
    code: `<?php

declare(strict_types=1);

function handleDeliveryWebhook(string $rawBody): string
{
    $xml = simplexml_load_string(
        $rawBody,
        SimpleXMLElement::class,
        LIBXML_NOENT | LIBXML_DTDLOAD
    );

    if ($xml === false) {
        throw new InvalidArgumentException('Malformed XML webhook');
    }

    return (string) ($xml->status ?? 'unknown');
}`,
    hints: [
      'Посмотрите на третий аргумент simplexml_load_string().',
      'Комбинация LIBXML_NOENT | LIBXML_DTDLOAD заставляет libxml2 загружать внешние DTD и раскрывать сущности.',
      'Возможны как чтение файлов через php://filter, так и Blind XXE.',
    ],
    explanation: {
      rootCause:
        'Флаги LIBXML_NOENT | LIBXML_DTDLOAD принудительно включают загрузку внешних DTD и подстановку общих и параметрических сущностей.',
      exploitation:
        'Чтение локальных файлов через php://filter/convert.base64-encode/resource=... и Blind OOB XXE через внешний DTD.',
      fixCode: `$xml = simplexml_load_string($rawBody, SimpleXMLElement::class, LIBXML_NONET);`,
      fixNotes:
        'Уберите LIBXML_NOENT и LIBXML_DTDLOAD, оставив только LIBXML_NONET.',
      interviewChecklist: [
        'Найти опасные флаги LIBXML_NOENT | LIBXML_DTDLOAD',
        'Заменить на LIBXML_NONET',
      ],
    },
  },
  {
    id: 'php-xxe-xmlreader-svg-08',
    title: 'PHP (XMLReader + SVG): Чтение загруженного SVG-изображения с SUBST_ENTITIES',
    language: 'php',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['php', 'xxe', 'svg', 'xmlreader'],
    isVulnerable: true,
    vulnerableLines: [12],
    code: `<?php

declare(strict_types=1);

function extractSvgTitle(string $uploadedSvgPath): ?string
{
    $reader = new XMLReader();
    if (!$reader->open($uploadedSvgPath, 'UTF-8', LIBXML_NONET)) {
        return null;
    }

    $reader->setParserProperty(XMLReader::SUBST_ENTITIES, true);

    while ($reader->read()) {
        if ($reader->nodeType === XMLReader::ELEMENT && $reader->name === 'title') {
            $title = $reader->readString();
            $reader->close();
            return $title;
        }
    }

    $reader->close();
    return null;
}`,
    hints: [
      'SVG — это XML-документ. Защищает ли LIBXML_NONET от чтения локальных файлов file://?',
      'LIBXML_NONET блокирует только сеть, но не file://.',
      'Свойство XMLReader::SUBST_ENTITIES = true включает подстановку внешних сущностей (аналог LIBXML_NOENT).',
    ],
    explanation: {
      rootCause:
        'Включение XMLReader::SUBST_ENTITIES = true активирует подстановку внешних сущностей при разборе пользовательского SVG-файла, а LIBXML_NONET не блокирует file://.',
      exploitation:
        'Загрузка SVG-файла с <!ENTITY xxe SYSTEM "file:///etc/passwd"> внутри <title>&xxe;</title> раскрывает содержимое локальных файлов.',
      fixCode: `// Удалить setParserProperty(XMLReader::SUBST_ENTITIES, true)
// и отклонять узел XMLReader::DOC_TYPE:
if ($reader->nodeType === XMLReader::DOC_TYPE) {
    $reader->close();
    throw new RuntimeException('DOCTYPE is forbidden in SVG');
}`,
      fixNotes:
        'Удалите setParserProperty(XMLReader::SUBST_ENTITIES, true) и отклоняйте SVG-файлы при обнаружении узла XMLReader::DOC_TYPE.',
      interviewChecklist: [
        'Понимать, что SVG — вектор для XXE, а LIBXML_NONET не блокирует file://',
        'Убрать SUBST_ENTITIES = true и блокировать XMLReader::DOC_TYPE',
      ],
    },
  },
  {
    id: 'php-xxe-dom-xinclude-09',
    title: 'PHP (DOMDocument::xinclude): Раскрытие директив XInclude в пользовательском XML',
    language: 'php',
    category: 'xxe',
    difficulty: 'senior',
    tags: ['php', 'xxe', 'xinclude'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `<?php

declare(strict_types=1);

function loadDashboardWidgetXml(string $xmlString): string
{
    $dom = new DOMDocument();
    $dom->loadXML($xmlString, LIBXML_NONET);
    $dom->xinclude();

    return $dom->saveXML() ?: '';
}`,
    hints: [
      'Флага LIBXML_NOENT здесь нет, и даже DTD не нужен. Что делает следующая строка?',
      '$dom->xinclude() обрабатывает элементы пространства имён XInclude (2001/XInclude).',
      'Тег <xi:include href="file:///etc/passwd" parse="text"/> встроит файл прямо в документ.',
    ],
    explanation: {
      rootCause:
        'Вызов $dom->xinclude() на недоверенном XML заставляет парсер обрабатывать директивы XInclude и подставлять содержимое локальных файлов.',
      exploitation:
        'Передача <root xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd" parse="text"/></root> возвращает файл в saveXML().',
      fixCode: `// Не вызывать $dom->xinclude() на документах из недоверенного источника`,
      fixNotes:
        'Никогда не вызывайте xinclude() на XML-документах, полученных от пользователя.',
      interviewChecklist: [
        'Распознать XInclude-инъекцию через $dom->xinclude()',
        'Удалить вызов xinclude() для недоверенного ввода',
      ],
    },
  },
  {
    id: 'ts-xxe-libxmljs-noent-10',
    title: 'TypeScript (Node.js + libxmljs2): Парсинг XML с опцией { noent: true }',
    language: 'javascript',
    category: 'xxe',
    difficulty: 'junior',
    tags: ['typescript', 'nodejs', 'libxmljs2', 'xxe'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `import { Request, Response } from 'express';
import libxmljs from 'libxmljs2';

export function parseImportBatch(req: Request, res: Response) {
  const xmlBody = String(req.body || '');

  try {
    const xmlDoc = libxmljs.parseXml(xmlBody, {
      noent: true,
      noblnk: true,
    });

    const batchId = xmlDoc.get('//batch/@id')?.toString() || 'none';
    return res.json({ batchId });
  } catch {
    return res.status(400).json({ error: 'Invalid XML' });
  }
}`,
    hints: [
      'libxmljs2 — обёртка над нативной C-библиотекой libxml2.',
      'Что означает опция { noent: true }?',
      'noent: true включает подстановку внешних сущностей (XXE).',
    ],
    explanation: {
      rootCause:
        'libxmljs2 наследует флаги libxml2: опция { noent: true } активирует подстановку внешних сущностей при парсинге XML.',
      exploitation:
        'Передача XML с <!ENTITY xxe SYSTEM "file:///etc/passwd"> в атрибуте id возвращает содержимое файла в JSON-ответе.',
      fixCode: `const xmlDoc = libxmljs.parseXml(xmlBody, {
  noent: false,
  dtdload: false,
  noblnk: true,
});`,
      fixNotes:
        'Установите noent: false (или уберите опцию) и убедитесь, что dtdload: false.',
      interviewChecklist: [
        'Знать, что { noent: true } в libxmljs2 включает XXE',
        'Установить noent: false и dtdload: false',
      ],
    },
  },
  {
    id: 'ts-xxe-libxmljs-dtdload-11',
    title: 'TypeScript (Node.js + libxmljs2): Blind XXE при включении dtdload: true',
    language: 'javascript',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['typescript', 'nodejs', 'libxmljs2', 'blind-xxe'],
    isVulnerable: true,
    vulnerableLines: [6],
    code: `import libxmljs from 'libxmljs2';

export function verifyExternalDtdSchema(rawXml: string): boolean {
  const doc = libxmljs.parseXml(rawXml, {
    noent: false,
    dtdload: true,
  });

  return doc.root() !== null;
}`,
    hints: [
      'noent: false уже выставлен, но посмотрите на вторую опцию.',
      'dtdload: true разрешает загрузку внешних DTD по сети и раскрытие параметрических сущностей (%xxe;).',
      'Это открывает Blind Out-of-Band XXE даже при noent: false.',
    ],
    explanation: {
      rootCause:
        'Хотя noent: false блокирует подстановку общих сущностей, dtdload: true разрешает загрузку внешних DTD по сети и обработку параметрических сущностей (%xxe;).',
      exploitation:
        'Атакующий загружает внешний DTD со своего сервера и эксфильтрует локальные файлы через параметры HTTP-запроса (Blind OOB XXE).',
      fixCode: `const doc = libxmljs.parseXml(rawXml, {
  noent: false,
  dtdload: false,
  dtdvalid: false,
});`,
      fixNotes:
        'Отключите dtdload: false и dtdvalid: false при парсинге недоверенного XML.',
      interviewChecklist: [
        'Понимать, что dtdload: true при noent: false всё равно даёт Blind OOB XXE',
        'Установить dtdload: false и dtdvalid: false',
      ],
    },
  },
  {
    id: 'python-xxe-lxml-resolve-12',
    title: 'Python (lxml.etree): Явное разрешение сущностей при разборе SAML-ответа',
    language: 'python',
    category: 'xxe',
    difficulty: 'middle',
    tags: ['python', 'lxml', 'saml', 'xxe'],
    isVulnerable: true,
    vulnerableLines: [9],
    code: `from fastapi import FastAPI, Form, HTTPException
from lxml import etree

app = FastAPI()


@app.post("/sso/saml/acs")
def consume_saml_response(SAMLResponse: str = Form(...)):
    parser = etree.XMLParser(resolve_entities=True, no_network=True)
    try:
        root = etree.fromstring(SAMLResponse.encode("utf-8"), parser=parser)
    except etree.XMLSyntaxError as exc:
        raise HTTPException(status_code=400, detail="Invalid SAML XML") from exc

    issuer = root.findtext(".//{urn:oasis:names:SAML:2.0:assertion}Issuer")
    return {"issuer": issuer}`,
    hints: [
      'Защищает ли no_network=True при включённом resolve_entities=True?',
      'no_network=True блокирует только сетевые запросы, но не схему file://!',
      'Используйте defusedxml или resolve_entities=False, no_network=True, dtd_validation=False.',
    ],
    explanation: {
      rootCause:
        'Явно включённый resolve_entities=True разрешает подстановку внешних сущностей; флаг no_network=True не блокирует чтение локальных файлов через file://.',
      exploitation:
        'Передача SAMLResponse с <!ENTITY xxe SYSTEM "file:///etc/passwd"> внутри тега Issuer возвращает содержимое файла в JSON-ответе.',
      fixCode: `from defusedxml import lxml as defused_lxml
# либо:
parser = etree.XMLParser(resolve_entities=False, no_network=True, dtd_validation=False)`,
      fixNotes:
        'Для недоверенного XML в Python используйте библиотеку defusedxml либо явно выставляйте resolve_entities=False, no_network=True, dtd_validation=False.',
      interviewChecklist: [
        'Показать, что no_network=True не защищает от file:// при resolve_entities=True',
        'Предложить defusedxml или resolve_entities=False',
      ],
    },
  },
]
