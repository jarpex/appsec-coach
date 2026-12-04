import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  "go-mass-gin-gorm-01": {
    title: "Go (Gin + GORM): Binding the request JSON directly into a database model",
    hints: [
      "Which fields of the User struct have json:\"...\" tags?",
      "c.ShouldBindJSON(&user) decodes JSON directly into the DB model, including Role and IsBanned.",
      "On registration the user can pass {\"role\": \"admin\"} and overwrite the default.",
    ],
    explanation: {
      rootCause: "Using the shared DB model User for incoming JSON binding (ShouldBindJSON) lets the client set privileged fields Role, IsBanned or ID.",
      exploitation: "Passing {\"email\":\"a@b.c\",\"full_name\":\"X\",\"role\":\"admin\"} on registration creates a user with the administrator role.",
      fixNotes: "Accept input into a separate DTO struct with only allowed fields, and mark privileged model fields with json:\"-\".",
      interviewChecklist: [
        "Notice the JSON binding directly into the GORM model with service fields",
        "Separate the input DTO from the DB model + json:\"-\" tags",
      ],
    },
  },
  "go-mass-echo-updates-map-02": {
    title: "Go (Echo + GORM): Updating a record via Updates(map[string]any) from the request body",
    hints: [
      "How does GORM Updates(map[string]any) handle the keys of the passed map?",
      "GORM updates any table columns matching the keys of the JSON object.",
      "A seller can send {\"is_verified\": true, \"commission_rate\": 0} (and also user_id!).",
    ],
    explanation: {
      rootCause: "Passing an unfiltered map[string]any from c.Bind(&updates) into GORM Updates() allows overwriting any columns of the SellerProfile table.",
      exploitation: "A seller sends {\"is_verified\": true, \"commission_rate\": 0}, obtaining verification status and a zero commission.",
      fixNotes: "Do not pass a raw map[string]any from the client into Updates(); decode into a strict DTO or copy only explicitly allowed keys.",
      interviewChecklist: [
        "Point out the danger of Updates(map[string]any) from the request body",
        "Replace with a DTO / key whitelist + .Select(...)",
      ],
    },
  },
  "go-mass-json-decode-existing-03": {
    title: "Go (net/http + encoding/json): Decoding JSON on top of an already loaded struct",
    hints: [
      "Note the order: first existing.ModerationStatus = \"pending\", then json.NewDecoder(r.Body).Decode(&existing).",
      "The fields ModerationStatus, IsPromoted, OwnerID and ID have public json tags.",
      "The incoming JSON will overwrite ModerationStatus back to \"approved\" and set IsPromoted: true.",
    ],
    explanation: {
      rootCause: "Decoding JSON directly on top of the existing model existing overwrites service fields (moderation_status, is_promoted, owner_id, id) after \"pending\" has already been set.",
      exploitation: "The attacker passes {\"moderation_status\": \"approved\", \"is_promoted\": true}, bypassing moderation and paid promotion.",
      fixNotes: "Decode the request into a separate UpdateAdvertInput struct with only editable fields and copy them explicitly into existing.",
      interviewChecklist: [
        "See the overwriting of service fields on Decode(&existing)",
        "Introduce a separate UpdateAdvertInput DTO and explicit field copying",
      ],
    },
  },
  "php-mass-laravel-guarded-04": {
    title: "PHP (Laravel Eloquent): Disabling protection via $guarded = [] and $request->all()",
    hints: [
      "What does the protected $guarded = []; property do in an Eloquent model?",
      "It disables mass-assignment protection for all table columns.",
      "And $request->all() passes all parameters from the JSON/form and query string into update().",
    ],
    explanation: {
      rootCause: "An empty $guarded = [] completely disables Eloquent's Mass Assignment protection, and $request->all() passes all input parameters into $user->update().",
      exploitation: "The user passes {\"is_admin\": 1, \"balance\": 50000} when updating their profile and obtains admin rights / a balance.",
      fixNotes: "Explicitly list safe fields in the model's $fillable and pass only $request->only([...]) or $request->validated() into update().",
      interviewChecklist: [
        "Point out the dangerous combination $guarded = [] + $request->all()",
        "Propose $fillable in the model and $request->validated() / only() in the controller",
      ],
    },
  },
  "php-mass-laravel-formrequest-all-05": {
    title: "PHP (Laravel): Validation via FormRequest followed by passing $request->all()",
    hints: [
      "StoreAdvertRequest validated the fields described in rules(). But what does $request->all() return?",
      "$request->all() returns ALL request fields, including those not in rules()!",
      "Instead of $request->all(), in Laravel you need to pass $request->validated().",
    ],
    explanation: {
      rootCause: "Passing $request->all() instead of $request->validated() after FormRequest validation includes all unvalidated fields from the request (and if they are in the model's $fillable, they will be written to the DB).",
      exploitation: "If the model's $fillable contains status or tariff_plan (for example, for the admin panel), the user supplies them when creating a listing.",
      fixNotes: "Always use $request->validated() (or $request->safe()->only([...])) instead of $request->all().",
      interviewChecklist: [
        "Distinguish $request->all() from $request->validated() in a Laravel FormRequest",
        "Replace with $request->validated()",
      ],
    },
  },
  "php-mass-symfony-populate-06": {
    title: "PHP (Symfony Serializer + Doctrine): Deserializing JSON directly into an Entity",
    hints: [
      "What does the Symfony Serializer do with the OBJECT_TO_POPULATE option?",
      "It calls all public setters of the Account entity for each key from the JSON body.",
      "If Account has setRoles() or setCreditLimit(), the client can call them. You need a DTO or AbstractNormalizer::ATTRIBUTES.",
    ],
    explanation: {
      rootCause: "The Symfony Serializer with OBJECT_TO_POPULATE on a Doctrine Entity calls any public setters/properties of the Account entity by the keys from the incoming JSON.",
      exploitation: "Sending {\"roles\": [\"ROLE_ADMIN\"]} or {\"internalCreditLimit\": 1000000} overwrites the account's privileged fields.",
      fixNotes: "Restrict fields via AbstractNormalizer::ATTRIBUTES (or serialization groups #[Groups]), or deserialize the request into a separate DTO class.",
      interviewChecklist: [
        "Understand the risk of OBJECT_TO_POPULATE on a Doctrine Entity",
        "Add AbstractNormalizer::ATTRIBUTES or a separate DTO",
      ],
    },
  },
  "ts-mass-prisma-spread-07": {
    title: "TypeScript (Express + Prisma): Passing ...req.body into prisma.user.update",
    hints: [
      "What can be inside ...req.body when passed into Prisma data?",
      "Any fields of the User model from schema.prisma (role, isVerified, walletBalance).",
      "Extract only allowed fields explicitly (via a Zod schema).",
    ],
    explanation: {
      rootCause: "The spread operator ...req.body in prisma.user.update({ data: ... }) passes arbitrary fields from the request body directly into the ORM.",
      exploitation: "Sending {\"displayName\": \"Test\", \"role\": \"ADMIN\"} elevates the current user's privileges.",
      fixNotes: "Only explicitly extracted and validated fields should end up in data (for example, via Zod .strict()/.strip()).",
      interviewChecklist: [
        "Find ...req.body in prisma.user.update",
        "Replace with an explicit field whitelist via Zod",
      ],
    },
  },
  "ts-mass-nestjs-partial-08": {
    title: "TypeScript (NestJS + TypeORM): Accepting an Entity in @Body() and merging via Object.assign",
    hints: [
      "Why won't the NestJS ValidationPipe protect the @Body() payload: Partial<SellerStore> parameter?",
      "Partial<T> and TypeScript interfaces are erased when compiled to JS, so class-validator sees no metadata.",
      "Object.assign(store, payload) will overwrite any entity fields (rating, isVerified, ownerId).",
    ],
    explanation: {
      rootCause: "The utility type Partial<SellerStore> is erased at TS compile time, disabling ValidationPipe filtering, and Object.assign(store, payload) copies all JSON keys into the TypeORM entity.",
      exploitation: "A seller sends {\"isVerified\": true, \"rating\": 5.0, \"ownerId\": ...} and modifies the store's protected fields.",
      fixNotes: "Use an explicit DTO class with class-validator, ValidationPipe({ whitelist: true }) and explicit assignment of allowed fields.",
      interviewChecklist: [
        "Understand that Partial<Entity> is erased at runtime and bypasses ValidationPipe",
        "Replace with a DTO class + ValidationPipe({ whitelist: true })",
      ],
    },
  },
  "ts-mass-mongoose-set-09": {
    title: "TypeScript (Node.js + Mongoose): Updating a document via { $set: req.body }",
    hints: [
      "What does { $set: req.body } allow changing in Mongoose?",
      "Any field described in UserSchema, including isModerator and subscriptionTier.",
      "Build the $set object manually from only allowed fields (bio).",
    ],
    explanation: {
      rootCause: "Passing req.body entirely into the $set operator allows the client to modify any fields of the MongoDB schema (isModerator, subscriptionTier).",
      exploitation: "A request {\"bio\": \"hi\", \"isModerator\": true, \"subscriptionTier\": \"enterprise\"} elevates privileges and the plan tier.",
      fixNotes: "Build the object for $set manually exclusively from explicitly allowed and validated properties.",
      interviewChecklist: [
        "Find { $set: req.body } in Mongoose findByIdAndUpdate",
        "Explicitly specify { $set: { bio } }",
      ],
    },
  },
  "java-mass-spring-entity-10": {
    title: "Java (Spring Boot + Spring Data JPA): Accepting @RequestBody directly into an @Entity",
    hints: [
      "What does the @RequestBody parameter in the signup method accept?",
      "Jackson fills all fields of the @Entity PlatformUser that have setters (including setRole and setVerifiedSeller).",
      "Use a separate DTO / Java record (SignupRequest) and explicit mapping.",
    ],
    explanation: {
      rootCause: "Using the JPA entity PlatformUser as @RequestBody lets Jackson set the privileged fields role and verifiedSeller on registration.",
      exploitation: "POST /api/v1/signup with {\"email\":\"x@y.z\",\"role\":\"ADMIN\",\"verifiedSeller\":true} creates an administrator.",
      fixNotes: "Spring controllers should accept dedicated DTO classes or a Java record with a limited set of fields and map them explicitly into the @Entity.",
      interviewChecklist: [
        "Find @RequestBody PlatformUser (a JPA @Entity) in the controller",
        "Replace with a separate DTO / Java record",
      ],
    },
  },
  "java-mass-spring-modelattribute-11": {
    title: "Java (Spring MVC): Automatic binding of form parameters via @ModelAttribute",
    hints: [
      "How does the @ModelAttribute annotation work in Spring MVC?",
      "Spring WebDataBinder binds any form/query parameters to same-named setters of the object, even if the field is not in the HTML form.",
      "Passing personalDiscountPercent=100 will set a 100% discount. You need a clean DTO or @InitBinder with setAllowedFields.",
    ],
    explanation: {
      rootCause: "@ModelAttribute automatically binds all POST form or query-string parameters to setters of BillingAccountForm, including setPersonalDiscountPercent.",
      exploitation: "Adding the parameter personalDiscountPercent=100 to POST /billing/profile sets the maximum discount.",
      fixNotes: "Remove privileged fields from the form class or configure @InitBinder with binder.setAllowedFields(...).",
      interviewChecklist: [
        "Understand the risk of Spring @ModelAttribute (auto-binding to setters)",
        "Propose a separate DTO without privileged fields or @InitBinder setAllowedFields",
      ],
    },
  },
  "python-mass-fastapi-setattr-12": {
    title: "Python (FastAPI + SQLAlchemy): Dynamic assignment of ORM model attributes via setattr",
    hints: [
      "Look at model_config = {\"extra\": \"allow\"} in UserPatchPayload and the setattr(...) loop.",
      "extra=\"allow\" lets through any JSON keys, and hasattr(current_user, field) will return True for all UserORM columns!",
      "The client can pass {\"is_superuser\": true, \"credit_balance\": 100000}.",
    ],
    explanation: {
      rootCause: "The combination of Pydantic extra=\"allow\" and dynamic setattr(current_user, field, value) allows changing any attribute of the UserORM ORM model.",
      exploitation: "PATCH /api/v1/users/me with {\"is_superuser\": true, \"credit_balance\": 999999} grants superuser rights and a balance.",
      fixNotes: "Forbid extra fields in Pydantic (extra=\"forbid\") and update only explicitly allowed fields without dynamic setattr.",
      interviewChecklist: [
        "Find the extra=\"allow\" + setattr combination in the SQLAlchemy ORM",
        "Replace with extra=\"forbid\" and explicit updating of allowed fields",
      ],
    },
  },
  "go-safe-mass-assignment-dto-16": {
    title: "Go (Gin + GORM): Registering a new user account",
    hints: [
      "Which struct is the request JSON bound into — the GORM model User or a separate DTO?",
      "RegisterInput contains only Email and FullName.",
      "The Role and IsBanned fields are set hard in the server code and cannot be tampered with via JSON.",
    ],
    explanation: {
      rootCause: "This code is SAFE from Mass Assignment (Over-posting).",
      exploitation: "An attempt to pass \"role\": \"admin\" or \"id\": 1 in the JSON body is ignored, because binding goes into the limited DTO RegisterInput.",
      fixNotes: "Using a separate Input DTO instead of the DB model completely eliminates over-posting.",
      interviewChecklist: [
        "Confirm the separation of the input DTO (RegisterInput) and the DB model (User)",
        "Check that Role and IsBanned are set by the server",
      ],
    },
  },
}
export default map
