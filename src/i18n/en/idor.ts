import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-idor-invoice-01': {
    title: "Fetching a User's Invoice in Go",
    hints: [
      'Notice how the userID from the context is used after the != 0 check.',
      'This is an object-level authorization problem (BOLA / IDOR).',
      'The SELECT ... WHERE id = $1 SQL query is missing a user_id = $2 filter (or a subsequent inv.UserID == userID check).',
    ],
    explanation: {
      rootCause:
        'The handler checks authentication (userID != 0) but does not verify whether the requested invoiceID belongs to the current user.',
      exploitation:
        'An authenticated user iterates over numeric IDs (/invoices/1001, /invoices/1002...) and gains access to other users\u2019 invoices and PDF links.',
      fixNotes:
        'Better to constrain the query directly in SQL (WHERE id = $1 AND user_id = $2) and return 404 Not Found so as not to reveal the existence of someone else\u2019s resource. Also, for sensitive entities, UUIDs instead of sequential IDs are useful (as defense-in-depth, but not a replacement for an authorization check!).',
      interviewChecklist: [
        'Distinguish authentication (userID is present) from object-level authorization (IDOR/BOLA)',
        'Show that ID enumeration grants access to other users\u2019 data',
        'Add user_id = $2 to WHERE (or a permissions/roles check) and do not rely on UUIDs as the sole protection',
      ],
    },
  },
  'go-idor-receipt-log-01': {
    title: 'Go (net/http + sqlx): False sense of security from logging userID',
    hints: [
      'Notice exactly how the userID variable is used after being extracted from the context.',
      'Passing userID to h.logger.Info creates the illusion that it participates in business logic, but look at the SQL query.',
      'The SELECT ... FROM receipts WHERE id = $1 query is missing an ownership check (user_id = $2).',
    ],
    explanation: {
      rootCause:
        'The userID is pulled from the authorization context and logged in h.logger.Info, but the SQL query filters only by id = $1 without checking ownership of the receipt.',
      exploitation:
        'Any authenticated user can iterate over receiptID in the request path and download other users\u2019 receipts (amounts, order line items, PDF links).',
      fixNotes:
        'Add an AND user_id = $2 condition to the SQL query (or JOIN the orders table to verify ownership of the linked order) and return 404 Not Found when no row is found.',
      interviewChecklist: [
        'Notice that userID is used only for authentication and logging',
        'Point out the absence of a user_id filter in the SQL query',
        'Propose WHERE id = $1 AND user_id = $2 with a 404 response',
      ],
    },
  },
  'go-idor-nested-photo-02': {
    title: 'Go (Gin + GORM): BOLA on a nested resource when only the parent is checked',
    hints: [
      'The owner of the parent ad (advert.OwnerID == currentUserID) is checked correctly. What about next?',
      'Look at how the nested AdvertPhoto resource is deleted.',
      'db.Delete(&AdvertPhoto{}, photoID) deletes the photo by primary key photo_id only, without checking advert_id.',
    ],
    explanation: {
      rootCause:
        'The controller checks that the parent ad advert_id belongs to the current user, but then deletes the photo only by its primary key photo_id without verifying its relation to advert.ID.',
      exploitation:
        'The attacker passes the ID of their own ad in the URL (to pass the OwnerID check) and the ID of a photo from someone else\u2019s ad, deleting other users\u2019 media files.',
      fixNotes:
        'Always tie the child resource to the parent in the query condition: db.Where("id = ? AND advert_id = ?", photoID, advert.ID).Delete(&AdvertPhoto{}).',
      interviewChecklist: [
        'Show the broken link between the checked parent (advert_id) and the deleted child object (photo_id)',
        'Describe the attack via substituting your own advert_id and someone else\u2019s photo_id',
        'Fix via Where("id = ? AND advert_id = ?", photoID, advert.ID) and a RowsAffected check',
      ],
    },
  },
  'go-idor-grpc-batch-03': {
    title: 'Go (gRPC): Partial BOLA in a batch method when only the first element is checked',
    hints: [
      'The method accepts a slice of orderIDs, but look at which elements are checked for ownership by callerID.',
      'The permission check is performed only for orderIDs[0].',
      'By placing the ID of their own order as the first element, the attacker obtains the remaining orders via GetByIDs without a buyer_id filter.',
    ],
    explanation: {
      rootCause:
        'An optimization mistake in the batch method: authorization is checked only for the first element of the orderIDs array, orderIDs[0], and then GetByIDs loads the whole list without filtering by owner.',
      exploitation:
        'The attacker passes orderIDs = [ownOrderID, victimOrderID1, victimOrderID2, ...] \u2014 the check on the first element passes, and the service returns the other users\u2019 order data.',
      fixNotes:
        'The buyer_id = callerID check must be performed at the DB level across the whole batch query (WHERE id = ANY($1) AND buyer_id = $2) or for each element after loading.',
      interviewChecklist: [
        'Identify the permission check on only orderIDs[0]',
        'Show the exploitation vector via [own_ID, others_ID...]',
        'Move the buyer_id = callerID filter into the batch query',
      ],
    },
  },
  'go-idor-echo-bind-04': {
    title: 'Go (Echo): Overwriting UserID from the JSON body after initializing the struct',
    hints: [
      'Look at the order of initialization of req.UserID and the c.Bind(&req) call.',
      'Pay attention to the struct tag on the UserID field in AddressRequest.',
      'Since UserID has the tag json:"user_id", the c.Bind(&req) call will overwrite the trusted authUserID with a value from the incoming JSON.',
    ],
    explanation: {
      rootCause:
        'The UserID field in the DTO AddressRequest has the tag json:"user_id" and is initialized from the session BEFORE the c.Bind(&req) call. If "user_id" is present in the JSON body, the decoder overwrites the trusted identifier.',
      exploitation:
        'An authenticated user sends {"user_id": 12345, "city": "...", ...} and overwrites the delivery address of an arbitrary user.',
      fixNotes:
        'Internal identification fields must have the tag json:"-" (as well as form:"-" / query:"-") or be passed to the service layer as a separate argument (SaveDefaultAddress(ctx, authUserID, req)) isolated from the request DTO.',
      interviewChecklist: [
        'See the trusted field being overwritten by c.Bind(&req) after initialization',
        'Point out the json:"user_id" tag on the input DTO struct',
        'Use json:"-" or pass authUserID as a separate parameter to the service',
      ],
    },
  },
  'php-idor-laravel-tenant-05': {
    title: 'PHP (Laravel): Cross-tenant BOLA in a B2B account (permission check instead of company)',
    hints: [
      'Here the listings.promote permission is checked, but is that enough in a multi-tenant B2B application?',
      'The developer confused a permission check on an action (BFLA) with an object ownership check (BOLA).',
      'Listing::findOrFail($listingId) loads the listing globally without tying it to $user->company.',
    ],
    explanation: {
      rootCause:
        'Confusion of BFLA and BOLA: a manager at company A has the listings.promote permission and passes hasPermissionTo, but the Listing model is loaded globally without restricting by the current user\u2019s company_id.',
      exploitation:
        'A manager at company A calls the endpoint with a competitor\u2019s listingId (company B) and enables auto-renewal of paid listings on someone else\u2019s account.',
      fixNotes:
        'In a multi-tenant system, the query must go through the tenant relation ($user->company->listings()->findOrFail($listingId)) or through a Laravel Policy that checks $listing->company_id === $user->company_id.',
      interviewChecklist: [
        'Distinguish BFLA (permission on the listings.promote function) from BOLA (access to someone else\u2019s object)',
        'Show cross-tenant access between companies A and B',
        'Restrict the query by the tenant relation or a company_id check',
      ],
    },
  },
  'php-idor-symfony-uuid-06': {
    title: 'PHP (Symfony): BOLA when downloading an asynchronous report by UUID',
    hints: [
      'Is a UUIDv4 considered sufficient protection against access to someone else\u2019s resource?',
      'The controller checks only ROLE_USER and the report\u2019s readiness status, but not its owner.',
      'A UUID can leak through Referer, proxy logs, or browser history \u2014 an explicit getOwnerId() check is required.',
    ],
    explanation: {
      rootCause:
        'The export job\u2019s ownership check is missing: the developer relies on the unpredictability of UUIDv4 instead of object-level authorization.',
      exploitation:
        'If the UUID leaks through Referer headers, proxy server logs, screenshots, or browser history, any authenticated user can download someone else\u2019s report file.',
      fixNotes:
        'A UUID is protection against simple enumeration (defense-in-depth), but not a replacement for authorization. Always compare $job->getOwnerId() === $this->getUser()->getId() (or use a Symfony Voter).',
      interviewChecklist: [
        'Explain why UUIDv4 does not replace an authorization check (leaks via logs, Referer, sharing)',
        'Add an ownerId check in the query or a Symfony Voter',
      ],
    },
  },
  'php-idor-array-merge-07': {
    title: 'PHP: Overwriting the user identifier via array_merge',
    hints: [
      'Look at the behavior of array_merge($defaults, $payload) when string keys match.',
      'What happens if the client passes the key "user_id" in the JSON body?',
      'The second array overwrites the keys of the first: $record["user_id"] will be taken from $payload instead of $_SESSION["user_id"].',
    ],
    explanation: {
      rootCause:
        'PHP\u2019s array_merge function overwrites the string keys of the first array with identically named keys from the second array ($payload), which allows substituting user_id from the session.',
      exploitation:
        'The attacker sends {"card_token": "tok_evil", "user_id": 42, "is_default": 1} and links their own payout card as the default to the victim\u2019s account.',
      fixNotes:
        'Never mix security-context fields (user_id, role) with an untrusted array of user input. Pass $_SESSION["user_id"] directly into the prepared query.',
      interviewChecklist: [
        'Show the overwriting of string keys in array_merge($defaults, $payload)',
        'Describe linking someone else\u2019s payout card to the victim\u2019s account',
        'Remove the merge with $payload and pass user_id directly from $_SESSION',
      ],
    },
  },
  'ts-idor-prisma-reply-08': {
    title: 'TypeScript (Express + Prisma): Asymmetric BOLA (read closed, write open)',
    hints: [
      'senderId is taken from req.user?.id, but is the user\u2019s association with the ticket itself checked?',
      'Look at the ticket lookup in prisma.supportTicket.findUnique.',
      'There is no check that ticket.authorId === userId (or an agent role) before creating the message.',
    ],
    explanation: {
      rootCause:
        'Asymmetric BOLA: when implementing the POST handler for replying to a ticket, the developer took senderId from the session but forgot to check whether the ticket (ticket.authorId) belongs to the current user.',
      exploitation:
        'Any authenticated user can send messages into other users\u2019 support threads and enumerate the existence/status of other users\u2019 tickets via 404 and 409 response codes.',
      fixNotes:
        'Check authorId: userId directly in the DB query (findFirst with a compound filter) or explicitly verify access rights before checking the ticket\u2019s status, so as not to allow status enumeration via 409.',
      interviewChecklist: [
        'Note that taking senderId from the session does not protect against writing to someone else\u2019s ticket',
        'Point out the leak of someone else\u2019s ticket status via 404 vs 409',
        'Add authorId: userId to the Prisma filter (or an agent permission check)',
      ],
    },
  },
  'ts-idor-nestjs-draft-09': {
    title: 'TypeScript (NestJS + TypeORM): Seizing someone else\u2019s draft when publishing',
    hints: [
      'The public listing is created with a reference to user.id, but where does the draft itself come from?',
      'Look at the lookup condition in this.draftRepo.findOne.',
      'The where clause contains only { id: draftId } without ownerId: user.id.',
    ],
    explanation: {
      rootCause:
        'The source draft is loaded from TypeORM by id: draftId only, without checking the owner ownerId: user.id, even though the new listing is tied to user.id.',
      exploitation:
        'The attacker enumerates/guesses another user\u2019s draftId of an unpublished draft, publishes it under their own name, and gains access to the hidden content in the created listing.',
      fixNotes:
        'Add ownerId: user.id to the findOne condition (and, if necessary, to the createPublicAdvertFromDraft service method as an additional invariant).',
      interviewChecklist: [
        'Show that binding user.id when creating the result does not protect the source resource',
        'Describe the scenario of revealing/seizing someone else\u2019s draft',
        'Add ownerId: user.id to the TypeORM where',
      ],
    },
  },
  'ts-idor-graphql-cancel-10': {
    title: 'TypeScript (GraphQL Resolver): BOLA in a mutation with a flat input argument',
    hints: [
      'The GraphQL mutation checks ctx.user \u2014 but is the association of ctx.user.id with the found reservation checked?',
      'Look at the fields of the reservation object in the Context interface: it has buyerId.',
      'There is no check that reservation.buyerId === ctx.user.id before cancelling and initiating the refund.',
    ],
    explanation: {
      rootCause:
        'The GraphQL mutation resolver accepts a flat input.reservationId argument, checks only the fact of authentication ctx.user and the reservation\u2019s status, but does not compare reservation.buyerId === ctx.user.id.',
      exploitation:
        'Any authenticated user can cancel another user\u2019s active reservation and initiate a refund.',
      fixNotes:
        'Check object ownership (reservation.buyerId === ctx.user.id) inside the resolver or, even better, pass ctx.user.id to the repository/service method findByIdAndBuyer(id, ctx.user.id).',
      interviewChecklist: [
        'Note the typical GraphQL problem of flat mutations without a parent node',
        'Show the absence of a reservation.buyerId !== ctx.user.id check',
        'Add an ownership check before the ACTIVE status check',
      ],
    },
  },
  'java-idor-spring-preauth-11': {
    title: 'Java (Spring Boot): Bypassing @PreAuthorize on the parent ID in the URL',
    hints: [
      '@PreAuthorize honestly checks {userId} from the URL. Can it be bypassed by manipulating searchId?',
      'Are userId and searchId linked in any way inside the deleteSavedSearch method?',
      'savedSearchRepository.findById(searchId) does not check whether the search belongs to the given userId.',
    ],
    explanation: {
      rootCause:
        'The @PreAuthorize annotation checks only the match between {userId} from the URL and the current user\u2019s ID, but inside deleteSavedSearch the deletion is performed by searchId without checking its association with userId.',
      exploitation:
        'The attacker substitutes their own userId in the first part of the path (/api/v1/users/{myId}/saved-searches/{victimSearchId}), passes Spring Security successfully, and deletes someone else\u2019s saved search.',
      fixNotes:
        'Use a repository method with both identifiers (findByIdAndUserId / deleteByIdAndUserId) or check ownership inside the entity.',
      interviewChecklist: [
        'Explain why @PreAuthorize on {userId} gives a false sense of security',
        'Show substituting your own userId and someone else\u2019s searchId in the URL',
        'Replace findById(searchId) with findByIdAndUserId(searchId, userId)',
      ],
    },
  },
  'java-idor-spring-shop-12': {
    title: 'Java (Spring Boot): BOLA in an analytics endpoint via the shopId parameter',
    hints: [
      'The principal.isVerifiedSeller() check confirms seller status. But whose shop is passed in shopId?',
      'There is no link between principal and the shopId request parameter.',
      'Any verified seller can request a sales export for another shopId.',
    ],
    explanation: {
      rootCause:
        'The principal.isVerifiedSeller() check verifies only the role/account status (BFLA), but does not link the current seller with the requested shopId shop (BOLA).',
      exploitation:
        'Any verified seller on the marketplace substitutes another shop\u2019s shopId into the query parameter and downloads competitors\u2019 financial sales statistics.',
      fixNotes:
        'The controller or service must check shop ownership via shopRepository.existsByIdAndOwnerId(shopId, principal.getUserId()) (or via @PreAuthorize with a custom permission evaluator).',
      interviewChecklist: [
        'Distinguish the seller status check (isVerifiedSeller) from shop ownership (shopId)',
        'Show the leak of competitors\u2019 commercial statistics',
        'Add a check existsByIdAndOwnerId(shopId, principal.getUserId())',
      ],
    },
  },
  'python-idor-fastapi-invoice-01': {
    title: 'Python (FastAPI / SQLAlchemy): Fetching an invoice without an ownership check',
    hints: [
      'Is the current_user dependency used inside the handler?',
      'The DB query filters only by Invoice.id == invoice_id.',
      'Any authenticated user can iterate invoice_id and read other users\u2019 invoices.',
    ],
    explanation: {
      rootCause:
        'The current_user dependency checks only the fact of authentication, but the DB query does not filter by Invoice.owner_id == current_user.id.',
      exploitation:
        'An authenticated attacker iterates /api/v1/invoices/1..1000 and downloads other users\u2019 financial documents.',
      fixNotes:
        'Always include owner_id == current_user.id directly in the SQL filter (and return 404 so as not to reveal the existence of other users\u2019 IDs).',
      interviewChecklist: [
        'Notice that current_user is not used in the DB query',
        'Add owner scoping in the SQLAlchemy .filter(...)',
      ],
    },
  },
  'python-idor-django-body-userid-02': {
    title: 'Python (Django REST): Trusting user_id from the POST body during export',
    hints: [
      'Where does target_user_id come from in request_data_export?',
      'IsAuthenticated checks that the user is logged in, but target_user_id is taken from request.data.',
      'Substituting {"user_id": 42} returns links to another user\u2019s data exports.',
    ],
    explanation: {
      rootCause:
        'Instead of the identifier from the verified session (request.user.id), a client-supplied parameter request.data.get("user_id") is used.',
      exploitation:
        'The attacker sends {"user_id": 1} and obtains download_url links to archives of personal data for other accounts.',
      fixNotes:
        'Never accept user_id / account_id from the request body to access personal resources \u2014 take it exclusively from request.user.id.',
      interviewChecklist: [
        'Note the substitution of target_user_id from request.data instead of request.user.id',
        'Understand that IsAuthenticated does not replace object-level authorization',
      ],
    },
  },
  'go-safe-idor-invoice-06': {
    title: "Go (Gin): Fetching a user's invoice by ID",
    hints: [
      'Where does currentUserID come from and how does it participate in the DB query?',
      'auth_user_id is set by auth-middleware (and checked > 0), and the query filters by id = ? AND owner_id = ?.',
      'Attempting to request another user\u2019s invoiceID returns 404 without revealing the existence of another record.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE from IDOR / BOLA (provided that auth_user_id is set by a verified JWT/session middleware, not a client header).',
      exploitation:
        'Enumerating other users\u2019 IDs in the URL does not allow obtaining someone else\u2019s invoice, because the SQL query strictly includes the condition owner_id = currentUserID.',
      fixNotes:
        'The ownership check directly in the SQL condition (AND owner_id = ?) and a uniform 404 response \u2014 the gold standard of IDOR protection.',
      interviewChecklist: [
        'Verify that currentUserID is taken from the server-side authentication context',
        'Confirm owner_id scoping in the DB query',
      ],
    },
  },
  'python-safe-idor-fastapi-30': {
    title: "Python (FastAPI): Viewing a user's order details",
    hints: [
      'Where does the owner identifier owner_id in the repository query come from?',
      'current_user is injected via Depends(get_current_user), and the query filters by (order_id, current_user.id).',
      'When the owner does not match, 404 is returned without leaking information.',
    ],
    explanation: {
      rootCause: 'This code is SAFE from IDOR / BOLA.',
      exploitation:
        'The repository call passes both identifiers \u2014 order_id and the authenticated current_user.id \u2014 excluding access to other users\u2019 orders.',
      fixNotes:
        'Be able to quickly verify scoping by current_user.id in FastAPI dependencies.',
      interviewChecklist: [
        'Confirm that current_user is obtained via the server-side Depends(get_current_user)',
        'Check filtering by owner_id=current_user.id in the repository',
      ],
    },
  },
}
export default map