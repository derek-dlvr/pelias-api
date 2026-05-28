// Only allow safe JavaScript identifiers as JSONP callback names
// to prevent XSS injection via the callback parameter.
const SAFE_CALLBACK_PATTERN = /^[a-zA-Z_$][a-zA-Z0-9_$.[\]]*$/;

function middleware(req, res, next){

  // store old json function
  var json = res.json.bind(res);

  // replace with jsonp aware function
  res.json = function( data ){

    // jsonp
    if( req.query && req.query.callback ){

      // validate callback to prevent XSS
      if( !SAFE_CALLBACK_PATTERN.test(req.query.callback) ){
        res.status(400);
        res.header('Content-type','application/json');
        return json({ error: 'Invalid callback parameter' });
      }

      res.header('Content-type','application/javascript');
      return res.send( req.query.callback + '('+ JSON.stringify( data ) + ');' );
    }

    // regular json
    res.header('Content-type','application/json');
    return json( data );
  };

  next();
}

module.exports = middleware;