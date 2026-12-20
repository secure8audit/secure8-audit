jQuery(document).ready(function() {
	"use strict";
	jQuery('body').on( 'click', '.j-post-like', function(event) {
		event.preventDefault();
		var heart = jQuery(this);
		var post_id = heart.data("post_id");
		var post_check = heart.data("num_check");
		// heart.stop().fadeOut().fadeIn();
		jQuery.ajax({
			type: "post",
			url: ajax_var.url,
			data: "action=j-post-like&nonce="+ajax_var.nonce+"&it_pl_sd_post_like=&post_id="+post_id,
			success: function(count){
				if( count.indexOf( "already" ) !== -1 )
				{
					var lecount = count.replace("already","");
					if (lecount === "0")
					{
						lecount = "0";
					}
					heart.prop('title', '');
					// heart.removeClass("liked");
					heart.html(  "<i  class='ico icon-heart'></i>"+ (post_check == "1"?lecount:'') );
				}
				else
				{
					heart.prop('title', '');
                    // heart.addClass("liked");
                    heart.html(  "<i  class='ico icon-heart2 active-heart'></i>" + (post_check == "1"?count:'') );
                }
			}
		});
	});
});
